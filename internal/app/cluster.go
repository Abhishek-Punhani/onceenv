package app

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/Abhishek-Punhani/onceenv/internal/pb"
	"github.com/Abhishek-Punhani/onceenv/internal/project"
	"github.com/Abhishek-Punhani/onceenv/internal/remote"
	"github.com/Abhishek-Punhani/onceenv/internal/team"
)

// ClusterStatus is what a cluster last said about itself, checked against its key.
type ClusterStatus struct {
	ID, Name string
	Heard    time.Time // zero if it never reported
	Seq      int       // the last change it has accepted
	Agent    string
	Targets  map[string]*pb.TargetStatus
}

// Watch calls fn with the state of all clusters, now and after every report,
// until fn returns true or ctx ends. t is the local, verified team file: nothing
// but reports is taken from the hub, and those are signed by the clusters.
func (a *App) Watch(ctx context.Context, c *project.Config, t *team.Team, fn func([]ClusterStatus) bool) error {
	cl, err := a.client(c)
	if err != nil {
		return err
	}
	hub := &remote.Hub{Server: cl.Server, Key: cl.Key}
	seq, h := t.Head()
	conn, err := hub.Open(ctx, remote.Have{Project: t.ID(), Seq: seq, Hash: h, Reports: true})
	if err != nil {
		return err
	}
	defer conn.Close()
	known := map[string]ClusterStatus{}
	for {
		ch, err := conn.Recv(ctx)
		if err != nil {
			return err
		}
		for _, r := range ch.Reports {
			m := t.State.Members[r.Member]
			if m == nil || m.Machine == nil || m.Machine.Cluster == nil {
				continue
			}
			st, err := remote.ReadReport(r, t.ID(), m.Public)
			if err != nil {
				return errors.New("the hub sent a report that " + m.Public.Name + " did not sign")
			}
			s := ClusterStatus{ID: r.Member, Name: m.Public.Name, Heard: time.UnixMilli(st.Time), Seq: -1, Agent: st.Agent, Targets: map[string]*pb.TargetStatus{}}
			// It may have changes that are newer than this file. Then it has these too.
			if int(st.Head) > seq || t.Contains(int(st.Head), st.HeadHash) {
				s.Seq = int(st.Head)
			}
			for _, x := range st.Targets {
				s.Targets[x.Name] = x
			}
			if s.Heard.After(known[r.Member].Heard) {
				known[r.Member] = s
			}
		}
		var out []ClusterStatus
		for id, m := range t.State.Members {
			if m.Machine == nil || m.Machine.Cluster == nil {
				continue
			}
			s, ok := known[id]
			if !ok {
				s = ClusterStatus{ID: id, Name: m.Public.Name, Seq: -1}
			}
			out = append(out, s)
		}
		slices.SortFunc(out, func(x, y ClusterStatus) int {
			if x.Name < y.Name {
				return -1
			}
			return 1
		})
		if fn(out) {
			return nil
		}
	}
}
