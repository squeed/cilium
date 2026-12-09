// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package endpointstatus

import (
	"context"
	"fmt"
	"log/slog"

	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/job"
	"github.com/cilium/statedb"

	cmtypes "github.com/cilium/cilium/pkg/clustermesh/types"
	"github.com/cilium/cilium/pkg/k8s"
	cilium_v2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	"github.com/cilium/cilium/pkg/k8s/resource"
	slim_corev1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/api/core/v1"
	k8sTables "github.com/cilium/cilium/pkg/k8s/tables"
	"github.com/cilium/cilium/pkg/labels"
)

type podGetter struct {
	log *slog.Logger
	esc *endpointStatusController

	pods        resource.Resource[*slim_corev1.Pod]
	podStore    resource.Store[*slim_corev1.Pod]
	clusterInfo cmtypes.ClusterInfo

	db         *statedb.DB
	namespaces statedb.Table[k8sTables.Namespace]
}

type podGetterParams struct {
	cell.In

	Log  *slog.Logger
	ESC  *endpointStatusController
	Pods resource.Resource[*slim_corev1.Pod]
	CI   cmtypes.ClusterInfo
	JG   job.Group

	DB         *statedb.DB
	Namespaces statedb.Table[k8sTables.Namespace]
}

func newPodGetter(params podGetterParams) *podGetter {
	p := &podGetter{
		log: params.Log,
		esc: params.ESC,

		pods:        params.Pods,
		clusterInfo: params.CI,

		db:         params.DB,
		namespaces: params.Namespaces,
	}

	if params.JG != nil {
		params.JG.Add(job.Observer(
			"endpoint-validate-pod",
			p.onPodUpdate,
			params.Pods,
		))
		params.JG.Add(job.Observer(
			"endpoint-validate-pod-namespace",
			p.onNSUpdate,
			statedb.Observable(p.db, p.namespaces),
		))
	}

	p.esc.withResource(p)

	return p
}

func (p *podGetter) onPodUpdate(ctx context.Context, event resource.Event[*slim_corev1.Pod]) error {
	p.esc.referentUpdated(referent{
		GroupKind:      schema.GroupKind{Group: "Pod"},
		NamespacedName: types.NamespacedName{Namespace: event.Key.Namespace, Name: event.Key.Name},
	})
	return nil
}

func (p *podGetter) onNSUpdate(ctx context.Context, event statedb.Change[k8sTables.Namespace]) error {
	p.esc.referentUpdated(referent{
		GroupKind:      schema.GroupKind{Group: "Pod"},
		NamespacedName: types.NamespacedName{Namespace: event.Object.Name},
	})
	return nil
}

func (p *podGetter) initialize(ctx context.Context) error {
	var err error
	p.podStore, err = p.pods.Store(ctx)
	if err != nil {
		return err
	}

	_, nsDone := p.namespaces.Initialized(p.db.ReadTxn())
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-nsDone:
	}

	return nil
}

func (p *podGetter) groupKind() schema.GroupKind {
	return schema.GroupKind{Kind: "Pod"}
}

func (p *podGetter) validateCEP(cep *cilium_v2.CiliumEndpoint, id *cilium_v2.CiliumIdentity) (string, error) {
	ownerKey := resource.Key{
		Namespace: cep.Namespace,
		Name:      cep.OwnerReferences[0].Name,
	}
	pod, ok, err := p.podStore.GetByKey(ownerKey)
	if err != nil {
		// not reachable
		return "", nil
	}
	if !ok {
		return "pod not found", nil
	}

	ns, _, ok := p.namespaces.Get(p.db.ReadTxn(), k8sTables.NamespaceByName(cep.Namespace))
	if !ok {
		return "namespace not found", nil
	}

	// compute set of allowed labels
	namedPorts, podLabels := k8s.GetPodMetadata(p.log, p.clusterInfo, ns, pod)
	allowedLbls := labels.Map2Labels(podLabels, labels.LabelSourceK8s)
	for _, lbl := range k8s.NamedPortsIdentityLabels(namedPorts) {
		allowedLbls[lbl.Key] = lbl
	}

	// See that identity has a subset of the allowed pod labels (except CIDR)
	for key, value := range id.SecurityLabels {
		haveLbl := labels.NewLabel(key, value, "")
		if haveLbl.Source == labels.LabelSourceCIDR {
			// TODO: check this here
		} else {
			allowedValue, ok := allowedLbls.LookupLabel(&haveLbl)
			if !ok {
				return fmt.Sprintf("identity label %s not allowed", key), nil
			}
			if allowedValue != value {
				return fmt.Sprintf("identity label %s value mismatch", key), nil
			}
		}
	}

	if cep.Status.NodeName != "" && cep.Status.NodeName != pod.Spec.NodeName {
		return "nodename mistmatch", nil
	}

	return "", nil
}
