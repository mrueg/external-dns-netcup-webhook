package netcup

import (
	"context"
	"errors"
	"testing"

	rest "github.com/aellwein/netcup-dns-api/pkg/rest/v1"
	"github.com/prometheus/common/promslog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"sigs.k8s.io/external-dns/endpoint"
	"sigs.k8s.io/external-dns/plan"
)

type fakeRestClient struct {
	domains    map[string]rest.Domain
	records    map[int][]rest.Record
	meta       *rest.Meta
	applyErr   error
	revisions  int
	deleted    []string
	committed  []string
	changeSets []rest.ChangeSet
}

func (f *fakeRestClient) GetDomains(_ context.Context, fqdn string) ([]rest.Domain, error) {
	d, ok := f.domains[fqdn]
	if !ok {
		return nil, &rest.APIError{Errors: []rest.Message{{Code: rest.CodeResourceDoesNotExist}}}
	}
	return []rest.Domain{d}, nil
}

func (f *fakeRestClient) CreateRevision(_ context.Context, _ int) (*rest.Revision, error) {
	f.revisions++
	return &rest.Revision{Identifier: "rev", State: "draft"}, nil
}

func (f *fakeRestClient) DeleteRevision(_ context.Context, _ int, revisionId string) error {
	f.deleted = append(f.deleted, revisionId)
	return nil
}

func (f *fakeRestClient) CommitRevision(_ context.Context, _ int, revisionId string) (*rest.Revision, error) {
	f.committed = append(f.committed, revisionId)
	return &rest.Revision{Identifier: revisionId}, nil
}

func (f *fakeRestClient) ListRecords(_ context.Context, domainId int, _ string) ([]rest.Record, *rest.Meta, error) {
	return f.records[domainId], f.meta, nil
}

func (f *fakeRestClient) ApplyRevisionChangeSet(_ context.Context, _ int, revisionId string, changes rest.ChangeSet) (*rest.Revision, error) {
	if f.applyErr != nil {
		return nil, f.applyErr
	}
	f.changeSets = append(f.changeSets, changes)
	return &rest.Revision{Identifier: revisionId}, nil
}

func ttl(v int) *int { return &v }

func newFakeRestProvider(client *fakeRestClient, zones ...string) *NetcupRestProvider {
	return &NetcupRestProvider{
		client:       client,
		domainFilter: endpoint.NewDomainFilter(zones),
		logger:       promslog.NewNopLogger(),
	}
}

func exampleRestClient() *fakeRestClient {
	return &fakeRestClient{
		domains: map[string]rest.Domain{"example.com": {Id: 1, Fqdn: "example.com", IsDnsManaged: true}},
		records: map[int][]rest.Record{1: {
			{Identifier: "ns", Name: "@", Type: rest.RecordTypeNS, Rdata: "root-dns.netcup.net.", Immutable: true},
			{Identifier: "a1", Name: "www", Type: rest.RecordTypeA, Rdata: "192.0.2.1", Ttl: ttl(300)},
			{Identifier: "a2", Name: "www", Type: rest.RecordTypeA, Rdata: "192.0.2.2", Ttl: ttl(300)},
			{Identifier: "c", Name: "alias", Type: rest.RecordTypeCNAME, Rdata: "www.example.com.", Ttl: ttl(3600)},
			{Identifier: "mx", Name: "@", Type: rest.RecordTypeMX, Rdata: "10 mail.example.com.", Ttl: ttl(3600)},
			{Identifier: "t", Name: "www", Type: rest.RecordTypeTXT, Rdata: "\"heritage=external-dns\"", Ttl: nil},
		}},
	}
}

func TestNewNetcupRestProvider(t *testing.T) {
	logger := promslog.NewNopLogger()
	_, err := NewNetcupRestProvider(&[]string{"example.com"}, "token", false, logger)
	assert.NoError(t, err)
	_, err = NewNetcupRestProvider(&[]string{"example.com"}, "", false, logger)
	assert.Error(t, err)
	_, err = NewNetcupRestProvider(&[]string{}, "token", false, logger)
	assert.Error(t, err)
}

func TestNetcupRestRecords(t *testing.T) {
	client := exampleRestClient()
	p := newFakeRestProvider(client, "example.com")

	endpoints, err := p.Records(context.Background())
	require.NoError(t, err)

	expected := map[string]*endpoint.Endpoint{
		"A/www.example.com":       endpoint.NewEndpointWithTTL("www.example.com", "A", 300, "192.0.2.1", "192.0.2.2"),
		"CNAME/alias.example.com": endpoint.NewEndpointWithTTL("alias.example.com", "CNAME", 3600, "www.example.com"),
		"MX/example.com":          endpoint.NewEndpointWithTTL("example.com", "MX", 3600, "10 mail.example.com"),
		"TXT/www.example.com":     endpoint.NewEndpointWithTTL("www.example.com", "TXT", 0, "heritage=external-dns"),
	}
	require.Len(t, endpoints, len(expected), "immutable NS record must be left out")
	for _, ep := range endpoints {
		want, ok := expected[ep.RecordType+"/"+ep.DNSName]
		require.True(t, ok, "unexpected endpoint %s", ep)
		assert.Equal(t, want.Targets, ep.Targets)
		assert.Equal(t, want.RecordTTL, ep.RecordTTL)
	}

	assert.Equal(t, 1, client.revisions)
	assert.Equal(t, []string{"rev"}, client.deleted, "draft revision must be discarded")
	assert.Empty(t, client.committed)
}

func TestNetcupRestRecordsErrors(t *testing.T) {
	t.Run("not DNS managed", func(t *testing.T) {
		client := exampleRestClient()
		client.domains["example.com"] = rest.Domain{Id: 1, Fqdn: "example.com", IsDnsManaged: false}
		_, err := newFakeRestProvider(client, "example.com").Records(context.Background())
		assert.ErrorContains(t, err, "cannot be managed through the netcup REST API")
	})
	t.Run("unknown domain", func(t *testing.T) {
		_, err := newFakeRestProvider(exampleRestClient(), "other.org").Records(context.Background())
		assert.Error(t, err)
	})
	t.Run("paginated records", func(t *testing.T) {
		client := exampleRestClient()
		client.meta = &rest.Meta{Pagination: &rest.Pagination{Page: 1, LastPage: 2}}
		_, err := newFakeRestProvider(client, "example.com").Records(context.Background())
		assert.ErrorContains(t, err, "pages")
		assert.Equal(t, []string{"rev"}, client.deleted)
	})
}

func TestNetcupRestRecordsDryRun(t *testing.T) {
	client := exampleRestClient()
	p := newFakeRestProvider(client, "example.com")
	p.dryRun = true
	endpoints, err := p.Records(context.Background())
	require.NoError(t, err)
	assert.Empty(t, endpoints)
	assert.Zero(t, client.revisions)
}

func TestNetcupRestApplyChanges(t *testing.T) {
	client := exampleRestClient()
	p := newFakeRestProvider(client, "example.com")

	changes := &plan.Changes{
		Create: []*endpoint.Endpoint{
			endpoint.NewEndpoint("new.example.com", "CNAME", "target.example.org"),
			endpoint.NewEndpointWithTTL("new.example.com", "TXT", 120, "\"heritage=external-dns,external-dns/owner=default\""),
		},
		UpdateOld: []*endpoint.Endpoint{
			endpoint.NewEndpointWithTTL("www.example.com", "A", 300, "192.0.2.1", "192.0.2.2"),
		},
		UpdateNew: []*endpoint.Endpoint{
			endpoint.NewEndpointWithTTL("www.example.com", "A", 300, "192.0.2.3"),
		},
		Delete: []*endpoint.Endpoint{
			endpoint.NewEndpoint("example.com", "MX", "10 mail.example.com"),
			endpoint.NewEndpoint("www.example.com", "TXT", "heritage=external-dns"),
			endpoint.NewEndpoint("gone.example.com", "A", "192.0.2.9"),
			endpoint.NewEndpoint("foo.other.org", "A", "192.0.2.9"),
		},
	}

	require.NoError(t, p.ApplyChanges(context.Background(), changes))

	require.Len(t, client.changeSets, 1)
	cs := client.changeSets[0]
	assert.False(t, cs.AutoCommit)
	assert.ElementsMatch(t, []rest.RecordInput{
		{Name: "new", Type: rest.RecordTypeCNAME, Rdata: "target.example.org.", Ttl: DefaultRestTTL},
		{Name: "new", Type: rest.RecordTypeTXT, Rdata: "heritage=external-dns,external-dns/owner=default", Ttl: 120},
		{Name: "www", Type: rest.RecordTypeA, Rdata: "192.0.2.3", Ttl: 300},
	}, cs.Create)
	// Deletes carry the existing records verbatim; unknown records are skipped.
	assert.ElementsMatch(t, []rest.RecordInput{
		{Name: "www", Type: rest.RecordTypeA, Rdata: "192.0.2.1", Ttl: 300},
		{Name: "www", Type: rest.RecordTypeA, Rdata: "192.0.2.2", Ttl: 300},
		{Name: "@", Type: rest.RecordTypeMX, Rdata: "10 mail.example.com.", Ttl: 3600},
		{Name: "www", Type: rest.RecordTypeTXT, Rdata: "\"heritage=external-dns\"", Ttl: DefaultRestTTL},
	}, cs.Delete)

	assert.Equal(t, []string{"rev"}, client.committed)
	assert.Empty(t, client.deleted, "committed revision must not be discarded")
}

func TestNetcupRestApplyChangesNoEffectiveChange(t *testing.T) {
	client := exampleRestClient()
	p := newFakeRestProvider(client, "example.com")

	changes := &plan.Changes{Delete: []*endpoint.Endpoint{endpoint.NewEndpoint("gone.example.com", "A", "192.0.2.9")}}
	require.NoError(t, p.ApplyChanges(context.Background(), changes))

	assert.Empty(t, client.changeSets)
	assert.Empty(t, client.committed)
	assert.Equal(t, []string{"rev"}, client.deleted)
}

func TestNetcupRestApplyChangesSkipsZonesWithoutChanges(t *testing.T) {
	client := exampleRestClient()
	p := newFakeRestProvider(client, "example.com", "example.org")

	changes := &plan.Changes{Create: []*endpoint.Endpoint{endpoint.NewEndpoint("a.example.com", "A", "192.0.2.1")}}
	require.NoError(t, p.ApplyChanges(context.Background(), changes))
	assert.Equal(t, 1, client.revisions, "example.org has no changes and must not be touched")
}

func TestNetcupRestApplyChangesFailure(t *testing.T) {
	client := exampleRestClient()
	client.applyErr = errors.New("boom")
	p := newFakeRestProvider(client, "example.com")

	changes := &plan.Changes{Create: []*endpoint.Endpoint{endpoint.NewEndpoint("a.example.com", "A", "192.0.2.1")}}
	assert.ErrorContains(t, p.ApplyChanges(context.Background(), changes), "boom")
	assert.Empty(t, client.committed)
	assert.Equal(t, []string{"rev"}, client.deleted, "failed draft must be discarded")
}

func TestNetcupRestApplyChangesDryRun(t *testing.T) {
	client := exampleRestClient()
	p := newFakeRestProvider(client, "example.com")
	p.dryRun = true

	changes := &plan.Changes{Create: []*endpoint.Endpoint{endpoint.NewEndpoint("a.example.com", "A", "192.0.2.1")}}
	require.NoError(t, p.ApplyChanges(context.Background(), changes))
	assert.Zero(t, client.revisions)
}

func TestRestRecordName(t *testing.T) {
	assert.Equal(t, "@", restRecordName("example.com", "example.com"))
	assert.Equal(t, "@", restRecordName("example.com.", "example.com"))
	assert.Equal(t, "www", restRecordName("www.example.com", "example.com"))
	assert.Equal(t, "a.b", restRecordName("a.b.example.com", "example.com"))
	assert.Equal(t, "*", restRecordName("*.example.com", "example.com"))
	assert.Equal(t, "_acme-challenge.www", restRecordName("_acme-challenge.www.example.com", "example.com"))
	assert.Equal(t, "www", restRecordName("www.müller.de", "müller.de"))
	assert.Equal(t, "www", restRecordName("www.xn--mller-kva.de", "müller.de"))
	assert.Equal(t, "xn--bcher-kva", restRecordName("bücher.müller.de", "xn--mller-kva.de"))
}

func TestRestRdataRoundTrip(t *testing.T) {
	tests := []struct {
		recordType rest.RecordType
		target     string
		rdata      string
	}{
		{rest.RecordTypeA, "192.0.2.1", "192.0.2.1"},
		{rest.RecordTypeAAAA, "2001:db8::1", "2001:db8::1"},
		{rest.RecordTypeCNAME, "www.example.com", "www.example.com."},
		{rest.RecordTypeNS, "ns1.example.com", "ns1.example.com."},
		{rest.RecordTypeMX, "10 mail.example.com", "10 mail.example.com."},
		{rest.RecordTypeSRV, "10 5 443 svc.example.com", "10 5 443 svc.example.com."},
		{rest.RecordTypeTXT, "v=spf1 -all", "v=spf1 -all"},
		{rest.RecordTypeCAA, "0 issue \"letsencrypt.org\"", "0 issue \"letsencrypt.org\""},
	}
	for _, tt := range tests {
		t.Run(string(tt.recordType), func(t *testing.T) {
			assert.Equal(t, tt.rdata, restRdata(tt.recordType, tt.target))
			assert.Equal(t, tt.target, restTarget(tt.recordType, tt.rdata))
		})
	}
	// Already qualified and quoted inputs are normalized too.
	assert.Equal(t, "www.example.com.", restRdata(rest.RecordTypeCNAME, "www.example.com."))
	assert.Equal(t, "text", restRdata(rest.RecordTypeTXT, "\"text\""))
	assert.Equal(t, "text", restTarget(rest.RecordTypeTXT, "\"text\""))
}
