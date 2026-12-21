package dcagent

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/dpnac/libreds/internal/dcproto"
)

// Actions on the replication topology asked from the console: pull the
// partitions from a partner now, take the FSMO roles.

var (
	// partnerName: a controller's short or full host name (never an
	// option for samba-tool).
	partnerName = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,252}[A-Za-z0-9])?$`)
	// namingContext: a partition DN.
	namingContext = regexp.MustCompile(`^(?i:(?:DC|CN)=[^,=]+)(?:,(?i:(?:DC|CN)=[^,=]+))*$`)
)

// mainFSMO are the five roles of a domain; Samba adds the DNS partitions'.
var mainFSMO = []string{"SchemaMaster", "InfrastructureMaster", "RidAllocationMaster", "PdcEmulationMaster", "DomainNamingMaster"}

// replicate pulls each partition from the partner (the controller's
// own replication, with its machine account, as showrepl).
func (a *Agent) replicate(ctx context.Context, l *log, p dcproto.ReplicatePayload) error {
	if !partnerName.MatchString(p.Source) {
		return fmt.Errorf("partenaire invalide : %q", p.Source)
	}
	if len(p.NamingContexts) == 0 {
		return errors.New("aucune partition à répliquer")
	}
	var failed []string
	for _, nc := range p.NamingContexts {
		if !namingContext.MatchString(nc) {
			return fmt.Errorf("partition invalide : %q", nc)
		}
		if _, err := a.run(ctx, l, nil, "samba-tool", "drs", "replicate", "127.0.0.1", p.Source, nc); err != nil {
			failed = append(failed, nc)
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("réplication depuis %s en échec pour %s", p.Source, strings.Join(failed, ", "))
	}
	return nil
}

// transferFSMO takes every FSMO role (run on the controller that gets
// them; the current owner hands them over by replication).
func (a *Agent) transferFSMO(ctx context.Context, l *log) error {
	_, terr := a.run(ctx, l, nil, "samba-tool", "fsmo", "transfer", "--role=all")
	out, err := a.run(ctx, l, nil, "samba-tool", "fsmo", "show")
	if err != nil {
		return fmt.Errorf("samba-tool fsmo show : %w", err)
	}
	host, _ := a.hostname()
	short, _, _ := strings.Cut(strings.ToUpper(host), ".")
	held := parseFSMO(out, short)
	var missing []string
	for _, r := range mainFSMO {
		if !slices.Contains(held, r) {
			missing = append(missing, r)
		}
	}
	if len(missing) > 0 {
		if terr != nil {
			return fmt.Errorf("rôles non transférés (%s) : %w", strings.Join(missing, ", "), terr)
		}
		return fmt.Errorf("rôles non transférés : %s", strings.Join(missing, ", "))
	}
	l.printf("rôles FSMO détenus : %s", strings.Join(held, ", "))
	return nil
}
