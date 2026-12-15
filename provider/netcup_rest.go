package netcup

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	rest "github.com/aellwein/netcup-dns-api/pkg/rest/v1"

	"sigs.k8s.io/external-dns/endpoint"
	"sigs.k8s.io/external-dns/plan"
	"sigs.k8s.io/external-dns/provider"
)

// DefaultRestTTL is the TTL given to records created through the REST API when
// the endpoint does not configure one. The REST API requires a TTL per record.
const DefaultRestTTL = 3600

// restAPI is the part of the netcup REST client the provider uses.
type restAPI interface {
	GetDomains(ctx context.Context, fqdn string) ([]rest.Domain, error)
	CreateRevision(ctx context.Context, domainId int) (*rest.Revision, error)
	DeleteRevision(ctx context.Context, domainId int, revisionId string) error
	CommitRevision(ctx context.Context, domainId int, revisionId string) (*rest.Revision, error)
	ListRecords(ctx context.Context, domainId int, revisionId string) ([]rest.Record, *rest.Meta, error)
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

	for _, zone := range p.domainFilter.Filters {
		punycodeZone, err := toPunycode(zone)
		if err != nil {
			return nil, err
		}

		domain, err := p.domain(ctx, punycodeZone)
		if err != nil {
			return nil, err
		}

		recs, err := p.readZone(ctx, domain, func(string, []rest.Record) error { return nil })
		if err != nil {
			return nil, err
		}
		p.logger.Info("got DNS records for domain", "domain", zone)

		endpoints = append(endpoints, restRecordsToEndpoints(recs, zone)...)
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

	zoneNames := make([]string, 0, len(perZoneChanges))
	for z := range perZoneChanges {
		zoneNames = append(zoneNames, z)
	}
	slices.Sort(zoneNames)

	for _, zoneName := range zoneNames {
		c := perZoneChanges[zoneName]
		if !c.HasChanges() {
			continue
		}

		domain, err := p.domain(ctx, zoneName)
		if err != nil {
			return err
		}

		_, err = p.readZone(ctx, domain, func(revisionId string, recs []rest.Record) error {
			changeSet := rest.ChangeSet{
				Delete: matchRestRecords(recs, append(slices.Clone(c.UpdateOld), c.Delete...), zoneName),
				Create: endpointsToRestRecords(append(slices.Clone(c.Create), c.UpdateNew...), zoneName),
			}
			if len(changeSet.Create) == 0 && len(changeSet.Delete) == 0 {
				p.logger.Debug("no effective changes for zone", "zone", zoneName)
				return nil
			}
			p.logger.Debug("applying change set", "zone", zoneName, "create", len(changeSet.Create), "delete", len(changeSet.Delete))

			if _, err := p.client.ApplyRevisionChangeSet(ctx, domain.Id, revisionId, changeSet); err != nil {
				return fmt.Errorf("unable to apply changes to zone '%s': %w", zoneName, err)
			}
			if _, err := p.client.CommitRevision(ctx, domain.Id, revisionId); err != nil {
				return fmt.Errorf("unable to commit changes to zone '%s': %w", zoneName, err)
			}
			return errCommitted
		})
		if err != nil {
			return err
		}
	}

	p.logger.Debug("update completed")
	return nil
}

// errCommitted is returned by a readZone callback that committed the draft
// revision, which must then not be discarded.
var errCommitted = errors.New("revision committed")

// readZone creates a draft revision of the zone, reads its records and hands
// both to fn. The draft is discarded afterwards, unless fn returns errCommitted.
func (p *NetcupRestProvider) readZone(ctx context.Context, domain *rest.Domain, fn func(revisionId string, recs []rest.Record) error) ([]rest.Record, error) {
	revision, err := p.client.CreateRevision(ctx, domain.Id)
	if err != nil {
		return nil, fmt.Errorf("unable to create DNS revision for domain '%s': %w", domain.Fqdn, err)
	}

	committed := false
	defer func() {
		if committed {
			return
		}
		// Use a fresh context, so the draft is cleaned up even if ctx was cancelled.
		if err := p.client.DeleteRevision(context.WithoutCancel(ctx), domain.Id, revision.Identifier); err != nil {
			p.logger.Warn("unable to discard draft DNS revision", "domain", domain.Fqdn, "revision", revision.Identifier, "error", err)
		}
	}()

	recs, meta, err := p.client.ListRecords(ctx, domain.Id, revision.Identifier)
	if err != nil && !rest.IsNotFound(err) {
		return nil, fmt.Errorf("unable to get DNS records for domain '%s': %w", domain.Fqdn, err)
	}
	// The endpoint takes no paging parameters. Acting on a partial view would
	// make external-dns create records that already exist, so refuse.
	if meta != nil && meta.Pagination != nil && meta.Pagination.LastPage > 1 {
		return nil, fmt.Errorf("DNS records for domain '%s' span %d pages, which is not supported", domain.Fqdn, meta.Pagination.LastPage)
	}

	if err := fn(revision.Identifier, recs); err != nil {
		if errors.Is(err, errCommitted) {
			committed = true
			return recs, nil
		}
		return nil, err
	}
	return recs, nil
}

// domain looks up the netcup domain for a zone, which must be a domain of the
// account itself and not merely lie below one.
func (p *NetcupRestProvider) domain(ctx context.Context, punycodeZone string) (*rest.Domain, error) {
	domains, err := p.client.GetDomains(ctx, punycodeZone)
	if err != nil {
		return nil, fmt.Errorf("unable to look up domain '%s': %w", punycodeZone, err)
	}
	if len(domains) == 0 {
		return nil, fmt.Errorf("domain '%s' is not a domain of this netcup account", punycodeZone)
	}
	domain := domains[0]
	if !domain.IsDnsManaged {
		return nil, fmt.Errorf("DNS of domain '%s' cannot be managed through the netcup REST API yet; use the CCP API credentials instead", punycodeZone)
	}
	return &domain, nil
}

// restRecordsToEndpoints groups records by name and type into endpoints.
// Immutable records, such as the zone's NS records, are left out.
func restRecordsToEndpoints(recs []rest.Record, zone string) []*endpoint.Endpoint {
	type key struct{ name, recordType string }
	groups := make(map[key]*endpoint.Endpoint)
	keys := make([]key, 0)

	for _, rec := range recs {
		if rec.Immutable {
			continue
		}
		k := key{rec.Name, string(rec.Type)}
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
			ep = endpoint.NewEndpointWithTTL(name, string(rec.Type), ttl)
			groups[k] = ep
			keys = append(keys, k)
		}
		ep.Targets = append(ep.Targets, restTarget(rec.Type, rec.Rdata))
	}

	slices.SortFunc(keys, func(a, b key) int {
		if c := strings.Compare(a.recordType, b.recordType); c != 0 {
			return c
		}
		return strings.Compare(a.name, b.name)
	})
	endpoints := make([]*endpoint.Endpoint, 0, len(keys))
	for _, k := range keys {
		endpoints = append(endpoints, groups[k])
	}
	return endpoints
}

// endpointsToRestRecords converts endpoints into records to create.
func endpointsToRestRecords(endpoints []*endpoint.Endpoint, zone string) []rest.RecordInput {
	records := make([]rest.RecordInput, 0)
	for _, ep := range endpoints {
		ttl := DefaultRestTTL
		if ep.RecordTTL.IsConfigured() {
			ttl = int(ep.RecordTTL)
		}
		name := restRecordName(ep.DNSName, zone)
		for _, target := range ep.Targets {
			records = append(records, rest.RecordInput{
				Name:  name,
				Type:  rest.RecordType(ep.RecordType),
				Rdata: restRdata(rest.RecordType(ep.RecordType), target),
				Ttl:   ttl,
			})
		}
	}
	return records
}

// matchRestRecords finds the existing records that the endpoints describe and
// returns them verbatim, so they can be deleted. Targets without a matching
// record are skipped.
func matchRestRecords(recs []rest.Record, endpoints []*endpoint.Endpoint, zone string) []rest.RecordInput {
	used := make([]bool, len(recs))
	records := make([]rest.RecordInput, 0)
	for _, ep := range endpoints {
		name := restRecordName(ep.DNSName, zone)
		for _, target := range ep.Targets {
			for i, rec := range recs {
				if used[i] || rec.Immutable || rec.Name != name || string(rec.Type) != ep.RecordType {
					continue
				}
				if restTarget(rec.Type, rec.Rdata) != restTarget(rec.Type, target) {
					continue
				}
				used[i] = true
				ttl := DefaultRestTTL
				if rec.Ttl != nil {
					ttl = *rec.Ttl
				}
				records = append(records, rest.RecordInput{Name: rec.Name, Type: rec.Type, Rdata: rec.Rdata, Ttl: ttl})
				break
			}
		}
	}
	return records
}

// restRecordName returns the punycode record name relative to the zone, or "@"
// for the zone apex.
func restRecordName(dnsName string, zone string) string {
	name, err := toPunycode(strings.TrimSuffix(dnsName, "."))
	if err != nil {
		name = dnsName
	}
	punycodeZone, err := toPunycode(zone)
	if err != nil {
		punycodeZone = zone
	}
	if name == punycodeZone {
		return "@"
	}
	return strings.TrimSuffix(name, "."+punycodeZone)
}

// restTarget converts record data from the REST API into an external-dns
// target: host names lose their trailing dot and TXT data its quotes.
func restTarget(recordType rest.RecordType, rdata string) string {
	switch recordType {
	case rest.RecordTypeTXT:
		return strings.Trim(rdata, "\"")
	case rest.RecordTypeCNAME, rest.RecordTypeNS, rest.RecordTypeMX, rest.RecordTypeSRV:
		return strings.TrimSuffix(strings.TrimSpace(rdata), ".")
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
