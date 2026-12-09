// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package endpointstatus

import (
	"log/slog"
	"strconv"

	"k8s.io/apimachinery/pkg/runtime/schema"

	cilium_v2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	"github.com/cilium/cilium/pkg/k8s/resource"
)

// A CiliumEndpoint is valid if:
// - it has an owner that we understand
// - that owner exists and matches
// - the identity exists
// - the identity's labels are a subset of the owner's labels, except
// - any CIDR labels contain the owner's IPs
func (esc *endpointStatusController) validateCEP(log *slog.Logger, cep *cilium_v2.CiliumEndpoint) (string, error) {
	if len(cep.OwnerReferences) != 1 {
		return "no owner reference", nil
	}

	if cep.Status.Identity == nil || cep.Status.Identity.ID == 0 {
		return "no identity", nil
	}

	cid, ok, err := esc.idStore.GetByKey(resource.Key{Name: strconv.FormatInt(cep.Status.Identity.ID, 10)})
	if err != nil {
		// unreachable
		return "", err
	}
	if !ok {
		return "identity not in store", nil
	}

	ownerRef := cep.OwnerReferences[0]

	gv, err := schema.ParseGroupVersion(ownerRef.APIVersion)
	if err != nil { //unreachable
		return "invalid owner APIVersion", nil
	}
	gk := schema.GroupKind{Group: gv.Group, Kind: ownerRef.Kind}
	getter, ok := esc.resources[gk]
	if !ok {
		return "unknown owner kind", nil
	}

	return getter.validateCEP(cep, cid)
}
