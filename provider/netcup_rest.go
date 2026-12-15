package netcup

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"

	rest "github.com/aellwein/netcup-dns-api/pkg/rest/v1"

	"sigs.k8s.io/external-dns/endpoint"
	"sigs.k8s.io/external-dns/plan"
	"sigs.k8s.io/external-dns/provider"
)

// DefaultRestTTL is the TTL given to records created through the REST API when
// the endpoint does not configure one. The REST API requires a TTL per record.
const DefaultRestTTL = 3600

// restRecordTypes are the record types the netcup REST API accepts.
var restRecordTypes = []rest.RecordType{
	rest.RecordTypeA, rest.RecordTypeAAAA, rest.RecordTypeCAA, rest.RecordTypeCNAME,
	rest.RecordTypeDS, rest.RecordTypeMX, rest.RecordTypeNS, rest.RecordTypeOPENPGPKEY,
	rest.RecordTypeSRV, rest.RecordTypeSMIMEA, rest.RecordTypeSSHFP, rest.RecordTypeTLSA,
	rest.RecordTypeTXT,
}

// restAPI is the part of the netcup REST client the provider uses.
type restAPI interface {
	GetDomains(ctx context.Context, fqdn string) ([]rest.Domain, error)
	CreateRevision(ctx context.Context, domainId int) (*rest.Revision, error)
	DeleteRevision(ctx context.Context, domainId int, revisionId string) error
	CommitRevision(ctx context.Context, domainId int, revisionId string) (*rest.Revision, error)
	ListRecords(ctx context.Context, domainId int, revisionId string) ([]rest.Record, *rest.Meta, error)
	DeleteRecord(ctx context.Context, domainId int, revisionId string, recordId string) error
	ApplyRevisionChangeSet(ctx context.Context, domainId int, revisionId string, changes rest.ChangeSet) (*rest.Revision, error)
}

// NetcupRestProvider is an implementation of Provider for Netcup DNS that uses
// the netcup REST API (https://api.netcup.com/v1) instead of the CCP API.
//
// The REST API reads and changes records within zone revisions. To get a
// consistent view of the current zone, the provider creates a draft revision,
// which starts as a copy of the zone, and reads its records. Changes are
// applied to that same draft and committed in one step, so a zone is never
// left half-updated. Drafts that are not committed are discarded.
type NetcupRestProvider struct {
	provider.BaseProvider
	client       restAPI
	domainFilter *endpoint.DomainFilter
	dryRun       bool
	logger       *slog.Logger

	// mu serializes calls, so a slow sync cannot overlap the next one on the
	// same zone, and guards domains.
	mu      sync.Mutex
	domains map[string]rest.Domain
}

// NewNetcupRestProvider creates a new provider using the netcup REST API.
func NewNetcupRestProvider(domainFilterList *[]string, apiToken string, dryRun bool, logger *slog.Logger) (*NetcupRestProvider, error) {
	domainFilter := endpoint.NewDomainFilter(*domainFilterList)

	if !domainFilter.IsConfigured() {
		return nil, fmt.Errorf("netcup provider requires at least one configured domain in the domainFilter")
	}

	if apiToken == "" {
		return nil, fmt.Errorf("netcup REST provider requires an API token")
	}

	return &NetcupRestProvider{
		client:       rest.NewClient(apiToken, nil),
		domainFilter: domainFilter,
		dryRun:       dryRun,
		logger:       logger,
	}, nil
}

// Records delivers the list of Endpoint records for all zones.
func (p *NetcupRestProvider) Records(ctx context.Context) ([]*endpoint.Endpoint, error) {
	endpoints := make([]*endpoint.Endpoint, 0)

	if p.dryRun {
		p.logger.Debug("dry run - skipping REST API calls")
		return endpoints, nil
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	for _, zone := range p.domainFilter.Filters {
		punycodeZone, err := toPunycode(zone)
		if err != nil {
			return nil, err
		}
		domain, err := p.domain(ctx, punycodeZone)
		if err != nil {
			return nil, err
		}
		revisionId, recs, err := p.openDraft(ctx, domain)
		if err != nil {
			return nil, err
		}
		p.discardDraft(ctx, domain, revisionId)
		p.logger.Info("got DNS records for domain", "domain", zone)

		endpoints = append(endpoints, p.restRecordsToEndpoints(recs, zone)...)
	}

	for _, ep := range endpoints {
		p.logger.Debug("endpoints collected", "endpoints", ep.String())
	}
	return endpoints, nil
}

// ApplyChanges applies a given set of changes in a given zone.
func (p *NetcupRestProvider) ApplyChanges(ctx context.Context, changes *plan.Changes) error {
	if !changes.HasChanges() {
		p.logger.Debug("no changes detected - nothing to do")
		return nil
	}

	perZoneChanges, err := changesPerZone(changes, p.domainFilter.Filters, p.logger)
	if err != nil {
		return err
	}

	if p.dryRun {
		p.logger.Info("dry run - not applying changes")
		return nil
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	zoneNames := make([]string, 0, len(perZoneChanges))
	for z, c := range perZoneChanges {
		if c.HasChanges() {
			zoneNames = append(zoneNames, z)
		}
	}
	slices.Sort(zoneNames)

	for _, zoneName := range zoneNames {
		if err := p.applyZone(ctx, zoneName, perZoneChanges[zoneName]); err != nil {
			return err
		}
	}

	p.logger.Debug("update completed")
	return nil
}

// applyZone applies the changes of one zone in a draft revision and commits it.
// Deletes run first, by record identifier, then all creates in one change set.
func (p *NetcupRestProvider) applyZone(ctx context.Context, zoneName string, c *plan.Changes) error {
	domain, err := p.domain(ctx, zoneName)
	if err != nil {
		return err
	}
	revisionId, recs, err := p.openDraft(ctx, domain)
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			p.discardDraft(ctx, domain, revisionId)
		}
	}()

	deletes := matchRestRecords(recs, slices.Concat(c.UpdateOld, c.Delete), zoneName)
	creates := p.endpointsToRestRecords(slices.Concat(c.Create, c.UpdateNew), zoneName)
	deletes, creates = dropUnchanged(deletes, creates)
	if len(deletes) == 0 && len(creates) == 0 {
		p.logger.Debug("no effective changes for zone", "zone", zoneName)
		return nil
	}
	p.logger.Debug("applying changes", "zone", zoneName, "create", len(creates), "delete", len(deletes))

	for _, rec := range deletes {
		if err := p.client.DeleteRecord(ctx, domain.Id, revisionId, rec.Identifier); err != nil {
			return fmt.Errorf("unable to delete %s record '%s' in zone '%s': %w", rec.Type, rec.Name, zoneName, err)
		}
	}
	if len(creates) > 0 {
		if _, err := p.client.ApplyRevisionChangeSet(ctx, domain.Id, revisionId, rest.ChangeSet{Create: creates}); err != nil {
			return fmt.Errorf("unable to create records in zone '%s': %w", zoneName, err)
		}
	}
	if _, err := p.client.CommitRevision(ctx, domain.Id, revisionId); err != nil {
		return fmt.Errorf("unable to commit changes to zone '%s': %w", zoneName, err)
	}
	committed = true
	return nil
}

// openDraft creates a draft revision of the zone and reads its records. On
// success the caller must commit or discard the draft.
func (p *NetcupRestProvider) openDraft(ctx context.Context, domain rest.Domain) (string, []rest.Record, error) {
	revision, err := p.client.CreateRevision(ctx, domain.Id)
	if err != nil {
		return "", nil, fmt.Errorf("unable to create DNS revision for domain '%s': %w", domain.Fqdn, err)
	}

	recs, meta, err := p.client.ListRecords(ctx, domain.Id, revision.Identifier)
	if err == nil {
		err = checkComplete(meta, len(recs))
	}
	if err != nil {
		p.discardDraft(ctx, domain, revision.Identifier)
		return "", nil, fmt.Errorf("unable to get DNS records for domain '%s': %w", domain.Fqdn, err)
	}
	return revision.Identifier, recs, nil
}

// checkComplete refuses a record listing that is only one page of several. The
// endpoint takes no paging parameters, and acting on a partial view would make
// external-dns create records that already exist.
func checkComplete(meta *rest.Meta, count int) error {
	if meta == nil || meta.Pagination == nil {
		return nil
	}
	pg := meta.Pagination
	if pg.LastPage > 1 || pg.NextPage > 0 || pg.TotalEntries > count {
		return fmt.Errorf("record listing is paginated (%d of %d records), which is not supported", count, pg.TotalEntries)
	}
	return nil
}

// discardDraft deletes a draft revision. It uses a context without
// cancellation, so the draft is cleaned up even if ctx was cancelled.
func (p *NetcupRestProvider) discardDraft(ctx context.Context, domain rest.Domain, revisionId string) {
	if err := p.client.DeleteRevision(context.WithoutCancel(ctx), domain.Id, revisionId); err != nil {
		p.logger.Warn("unable to discard draft DNS revision", "domain", domain.Fqdn, "revision", revisionId, "error", err)
	}
}

// domain looks up the netcup domain for a zone, which must be a domain of the
// account itself and not merely lie below one. Lookups are cached.
func (p *NetcupRestProvider) domain(ctx context.Context, punycodeZone string) (rest.Domain, error) {
	if d, ok := p.domains[punycodeZone]; ok {
		return d, nil
	}
	domains, err := p.client.GetDomains(ctx, punycodeZone)
	if err != nil {
		return rest.Domain{}, fmt.Errorf("unable to look up domain '%s': %w", punycodeZone, err)
	}
	i := slices.IndexFunc(domains, func(d rest.Domain) bool {
		return strings.EqualFold(strings.TrimSuffix(d.Fqdn, "."), punycodeZone)
	})
	if i < 0 {
		return rest.Domain{}, fmt.Errorf("domain '%s' is not a domain of this netcup account", punycodeZone)
	}
	if !domains[i].IsDnsManaged {
		return rest.Domain{}, fmt.Errorf("DNS of domain '%s' cannot be managed through the netcup REST API yet; use the CCP API credentials instead", punycodeZone)
	}
	if p.domains == nil {
		p.domains = make(map[string]rest.Domain)
	}
	p.domains[punycodeZone] = domains[i]
	return domains[i], nil
}

// restRecordsToEndpoints groups records by name and type into endpoints.
// Immutable records, such as the zone's NS records, are left out.
func (p *NetcupRestProvider) restRecordsToEndpoints(recs []rest.Record, zone string) []*endpoint.Endpoint {
	type key struct{ recordType, name string }
	groups := make(map[key]*endpoint.Endpoint)

	for _, rec := range recs {
		if rec.Immutable {
			continue
		}
		k := key{string(rec.Type), rec.Name}
		ep, ok := groups[k]
		if !ok {
			name := rec.Name + "." + zone
			if rec.Name == "@" {
				name = zone
			}
			var ttl endpoint.TTL
			if rec.Ttl != nil {
				ttl = endpoint.TTL(*rec.Ttl)
			}
			ep = endpoint.NewEndpointWithTTL(name, k.recordType, ttl)
			if ep == nil {
				p.logger.Warn("skipping record with invalid name", "name", name, "type", rec.Type)
				continue
			}
			groups[k] = ep
		}
		ep.Targets = append(ep.Targets, restTarget(rec.Type, rec.Rdata))
	}

	keys := make([]key, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b key) int {
		return strings.Compare(a.recordType+":"+a.name, b.recordType+":"+b.name)
	})
	endpoints := make([]*endpoint.Endpoint, 0, len(keys))
	for _, k := range keys {
		endpoints = append(endpoints, groups[k])
	}
	return endpoints
}

// endpointsToRestRecords converts endpoints into records to create. Endpoints
// outside the zone or of a type the REST API does not accept are skipped, so
// they cannot make the whole change set fail.
func (p *NetcupRestProvider) endpointsToRestRecords(endpoints []*endpoint.Endpoint, zone string) []rest.RecordInput {
	records := make([]rest.RecordInput, 0)
	for _, ep := range endpoints {
		recordType := rest.RecordType(ep.RecordType)
		if !slices.Contains(restRecordTypes, recordType) {
			p.logger.Warn("skipping record type not supported by the netcup REST API", "name", ep.DNSName, "type", ep.RecordType)
			continue
		}
		name, ok := restRecordName(ep.DNSName, zone)
		if !ok {
			p.logger.Warn("skipping record outside of zone", "name", ep.DNSName, "zone", zone)
			continue
		}
		ttl := DefaultRestTTL
		if ep.RecordTTL.IsConfigured() {
			ttl = int(ep.RecordTTL)
		}
		for _, target := range ep.Targets {
			records = append(records, rest.RecordInput{Name: name, Type: recordType, Rdata: restRdata(recordType, target), Ttl: ttl})
		}
	}
	return records
}

// matchRestRecords finds the existing records that the endpoints describe.
// Targets without a matching record are skipped.
func matchRestRecords(recs []rest.Record, endpoints []*endpoint.Endpoint, zone string) []rest.Record {
	used := make([]bool, len(recs))
	matched := make([]rest.Record, 0)
	for _, ep := range endpoints {
		name, ok := restRecordName(ep.DNSName, zone)
		if !ok {
			continue
		}
		for _, target := range ep.Targets {
			for i, rec := range recs {
				if used[i] || rec.Immutable || rec.Name != name || string(rec.Type) != ep.RecordType ||
					restTarget(rec.Type, rec.Rdata) != restTarget(rec.Type, target) {
					continue
				}
				used[i] = true
				matched = append(matched, rec)
				break
			}
		}
	}
	return matched
}

// dropUnchanged removes records that would be deleted and created again
// unchanged, as external-dns does with the registry TXT record on every update.
func dropUnchanged(deletes []rest.Record, creates []rest.RecordInput) ([]rest.Record, []rest.RecordInput) {
	keptDeletes := make([]rest.Record, 0, len(deletes))
	for _, rec := range deletes {
		i := slices.IndexFunc(creates, func(c rest.RecordInput) bool {
			return c.Name == rec.Name && c.Type == rec.Type && rec.Ttl != nil && c.Ttl == *rec.Ttl &&
				restTarget(c.Type, c.Rdata) == restTarget(rec.Type, rec.Rdata)
		})
		if i >= 0 {
			creates = slices.Delete(creates, i, i+1)
			continue
		}
		keptDeletes = append(keptDeletes, rec)
	}
	return keptDeletes, creates
}

// restRecordName returns the punycode record name relative to the zone, or "@"
// for the zone apex. It reports false if the name does not lie in the zone.
func restRecordName(dnsName string, zone string) (string, bool) {
	name, err := toPunycode(strings.TrimSuffix(dnsName, "."))
	if err != nil {
		name = dnsName
	}
	punycodeZone, err := toPunycode(zone)
	if err != nil {
		punycodeZone = zone
	}
	if name == punycodeZone {
		return "@", true
	}
	return strings.CutSuffix(name, "."+punycodeZone)
}

// restTarget converts record data from the REST API into an external-dns
// target the way external-dns normalizes its own: CNAME and NS lose their
// trailing dot, MX is normalized, SRV keeps it, and TXT data loses its quotes.
func restTarget(recordType rest.RecordType, rdata string) string {
	switch recordType {
	case rest.RecordTypeTXT:
		return strings.Trim(rdata, "\"")
	case rest.RecordTypeCNAME, rest.RecordTypeNS:
		return strings.TrimSuffix(strings.TrimSpace(rdata), ".")
	case rest.RecordTypeMX:
		return endpoint.NormalizeMXTarget(strings.TrimSpace(rdata))
	}
	return rdata
}

// restRdata converts an external-dns target into record data for the REST API,
// which is in zone file format: host names must be fully qualified.
func restRdata(recordType rest.RecordType, target string) string {
	switch recordType {
	case rest.RecordTypeTXT:
		return strings.Trim(target, "\"")
	case rest.RecordTypeCNAME, rest.RecordTypeNS, rest.RecordTypeMX, rest.RecordTypeSRV:
		target = strings.TrimSpace(target)
		if target != "" && !strings.HasSuffix(target, ".") {
			target += "."
		}
	}
	return target
}
