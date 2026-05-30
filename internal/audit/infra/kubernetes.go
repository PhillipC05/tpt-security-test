package infra

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"

	"github.com/tpt-security/tpt/internal/audit"
	"github.com/tpt-security/tpt/internal/db"
	"github.com/tpt-security/tpt/internal/mapping"
)

// KubernetesAuditor audits a Kubernetes cluster via kubectl.
type KubernetesAuditor struct {
	context   string // kubeconfig context; empty = current context
	namespace string // empty = all namespaces
	mapper    *mapping.Mapper
}

func NewKubernetesAuditor(kubeContext, namespace string, mapper *mapping.Mapper) *KubernetesAuditor {
	return &KubernetesAuditor{context: kubeContext, namespace: namespace, mapper: mapper}
}

func (k *KubernetesAuditor) Provider() string { return "kubernetes" }

func (k *KubernetesAuditor) Run(ctx context.Context, opts audit.AuditOptions) ([]audit.AuditCheck, error) {
	if _, err := exec.LookPath("kubectl"); err != nil {
		return nil, fmt.Errorf("kubectl not found in PATH — install kubectl and configure kubeconfig")
	}

	var checks []audit.AuditCheck
	for _, fn := range []func(context.Context, audit.AuditOptions) audit.AuditCheck{
		k.checkPrivilegedPods,
		k.checkNetworkPolicies,
		k.checkClusterAdminBindings,
		k.checkSecretsAsEnvVars,
		k.checkDefaultServiceAccountAutomount,
	} {
		checks = append(checks, fn(ctx, opts))
	}
	return checks, nil
}

func (k *KubernetesAuditor) kubectl(ctx context.Context, args ...string) ([]byte, error) {
	cmdArgs := []string{}
	if k.context != "" {
		cmdArgs = append(cmdArgs, "--context", k.context)
	}
	cmdArgs = append(cmdArgs, args...)
	cmd := exec.CommandContext(ctx, "kubectl", cmdArgs...)
	var out, stderr bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("kubectl %s: %w — %s", strings.Join(args[:min(2, len(args))], " "), err, stderr.String())
	}
	return out.Bytes(), nil
}

func (k *KubernetesAuditor) checkPrivilegedPods(ctx context.Context, opts audit.AuditOptions) audit.AuditCheck {
	data, err := k.kubectl(ctx, "get", "pods", "--all-namespaces", "-o", "json")
	if err != nil {
		return k.errCheck("k8s-privileged-pods", "Privileged Containers Check", err, opts)
	}

	var result struct {
		Items []struct {
			Metadata struct {
				Name      string `json:"name"`
				Namespace string `json:"namespace"`
			} `json:"metadata"`
			Spec struct {
				Containers []struct {
					Name            string `json:"name"`
					SecurityContext *struct {
						Privileged *bool `json:"privileged"`
					} `json:"securityContext"`
				} `json:"containers"`
			} `json:"spec"`
		} `json:"items"`
	}
	json.Unmarshal(data, &result)

	var privileged []string
	for _, pod := range result.Items {
		for _, c := range pod.Spec.Containers {
			if c.SecurityContext != nil && c.SecurityContext.Privileged != nil && *c.SecurityContext.Privileged {
				privileged = append(privileged, fmt.Sprintf("%s/%s (container: %s)", pod.Metadata.Namespace, pod.Metadata.Name, c.Name))
			}
		}
	}

	passed := len(privileged) == 0
	sev := db.SeverityHigh
	evidence := fmt.Sprintf("Checked %d pods. No privileged containers found.", len(result.Items))
	if len(privileged) > 0 {
		evidence = fmt.Sprintf("%d privileged container(s) found:\n%s", len(privileged), strings.Join(privileged, "\n"))
	}

	return audit.AuditCheck{
		ID:       "k8s-privileged-pods",
		Title:    "No Privileged Containers Running",
		Description: "Pods should not run with privileged: true in their security context",
		Passed:   passed,
		Severity: sev,
		Category: db.CategoryKubernetes,
		Evidence: evidence,
		Controls: k.mapper.Map(db.CategoryKubernetes, sev, opts.Frameworks),
	}
}

func (k *KubernetesAuditor) checkNetworkPolicies(ctx context.Context, opts audit.AuditOptions) audit.AuditCheck {
	nsData, err := k.kubectl(ctx, "get", "namespaces", "-o", "json")
	if err != nil {
		return k.errCheck("k8s-network-policies", "Network Policies Check", err, opts)
	}

	var nsResult struct {
		Items []struct {
			Metadata struct{ Name string `json:"name"` } `json:"metadata"`
		} `json:"items"`
	}
	json.Unmarshal(nsData, &nsResult)

	var unprotected []string
	for _, ns := range nsResult.Items {
		name := ns.Metadata.Name
		if name == "kube-system" || name == "kube-public" || name == "kube-node-lease" {
			continue
		}
		npData, err := k.kubectl(ctx, "get", "networkpolicies", "-n", name, "-o", "json")
		if err != nil {
			continue
		}
		var npResult struct {
			Items []interface{} `json:"items"`
		}
		json.Unmarshal(npData, &npResult)
		if len(npResult.Items) == 0 {
			unprotected = append(unprotected, name)
		}
	}

	passed := len(unprotected) == 0
	sev := db.SeverityMedium
	evidence := "All non-system namespaces have NetworkPolicy resources defined."
	if len(unprotected) > 0 {
		evidence = fmt.Sprintf("Namespaces with no NetworkPolicy:\n%s", strings.Join(unprotected, "\n"))
	}

	return audit.AuditCheck{
		ID:       "k8s-network-policies",
		Title:    "Network Policies Defined Per Namespace",
		Description: "Every non-system namespace should have at least one NetworkPolicy",
		Passed:   passed,
		Severity: sev,
		Category: db.CategoryKubernetes,
		Evidence: evidence,
		Controls: k.mapper.Map(db.CategoryKubernetes, sev, opts.Frameworks),
	}
}

func (k *KubernetesAuditor) checkClusterAdminBindings(ctx context.Context, opts audit.AuditOptions) audit.AuditCheck {
	data, err := k.kubectl(ctx, "get", "clusterrolebindings", "-o", "json")
	if err != nil {
		return k.errCheck("k8s-cluster-admin", "Cluster-Admin Bindings Check", err, opts)
	}

	var result struct {
		Items []struct {
			Metadata struct{ Name string `json:"name"` } `json:"metadata"`
			RoleRef  struct{ Name string `json:"name"` } `json:"roleRef"`
			Subjects []struct {
				Kind      string `json:"kind"`
				Name      string `json:"name"`
				Namespace string `json:"namespace"`
			} `json:"subjects"`
		} `json:"items"`
	}
	json.Unmarshal(data, &result)

	var dangerous []string
	for _, crb := range result.Items {
		if crb.RoleRef.Name != "cluster-admin" {
			continue
		}
		for _, s := range crb.Subjects {
			if s.Kind == "ServiceAccount" {
				dangerous = append(dangerous, fmt.Sprintf("%s/%s (binding: %s)", s.Namespace, s.Name, crb.Metadata.Name))
			}
		}
	}

	passed := len(dangerous) == 0
	sev := db.SeverityCritical
	evidence := "No ServiceAccounts have cluster-admin ClusterRoleBinding."
	if len(dangerous) > 0 {
		evidence = fmt.Sprintf("ServiceAccounts with cluster-admin:\n%s", strings.Join(dangerous, "\n"))
	}

	return audit.AuditCheck{
		ID:       "k8s-cluster-admin",
		Title:    "No ServiceAccounts Bound to cluster-admin",
		Description: "ServiceAccounts should not have cluster-admin ClusterRoleBinding",
		Passed:   passed,
		Severity: sev,
		Category: db.CategoryKubernetes,
		Evidence: evidence,
		Controls: k.mapper.Map(db.CategoryKubernetes, sev, opts.Frameworks),
	}
}

func (k *KubernetesAuditor) checkSecretsAsEnvVars(ctx context.Context, opts audit.AuditOptions) audit.AuditCheck {
	data, err := k.kubectl(ctx, "get", "pods", "--all-namespaces", "-o", "json")
	if err != nil {
		return k.errCheck("k8s-secrets-env", "Secrets as Environment Variables Check", err, opts)
	}

	var result struct {
		Items []struct {
			Metadata struct {
				Name      string `json:"name"`
				Namespace string `json:"namespace"`
			} `json:"metadata"`
			Spec struct {
				Containers []struct {
					Name string `json:"name"`
					Env  []struct {
						ValueFrom *struct {
							SecretKeyRef *struct{ Name string `json:"name"` } `json:"secretKeyRef"`
						} `json:"valueFrom"`
					} `json:"env"`
				} `json:"containers"`
			} `json:"spec"`
		} `json:"items"`
	}
	json.Unmarshal(data, &result)

	var exposed []string
	for _, pod := range result.Items {
		for _, c := range pod.Spec.Containers {
			for _, env := range c.Env {
				if env.ValueFrom != nil && env.ValueFrom.SecretKeyRef != nil {
					exposed = append(exposed, fmt.Sprintf("%s/%s uses secret %q as env var",
						pod.Metadata.Namespace, pod.Metadata.Name, env.ValueFrom.SecretKeyRef.Name))
					break
				}
			}
		}
	}

	passed := len(exposed) == 0
	sev := db.SeverityMedium
	evidence := "No pods expose Kubernetes Secrets as environment variables."
	if len(exposed) > 0 {
		sample := exposed
		if len(sample) > 10 {
			sample = append(sample[:10], fmt.Sprintf("...and %d more", len(exposed)-10))
		}
		evidence = fmt.Sprintf("%d pod(s) expose secrets as env vars (prefer volume mounts):\n%s", len(exposed), strings.Join(sample, "\n"))
	}

	return audit.AuditCheck{
		ID:       "k8s-secrets-env",
		Title:    "Secrets Not Exposed as Environment Variables",
		Description: "Kubernetes Secrets should be mounted as volumes, not injected as environment variables",
		Passed:   passed,
		Severity: sev,
		Category: db.CategoryKubernetes,
		Evidence: evidence,
		Controls: k.mapper.Map(db.CategoryKubernetes, sev, opts.Frameworks),
	}
}

func (k *KubernetesAuditor) checkDefaultServiceAccountAutomount(ctx context.Context, opts audit.AuditOptions) audit.AuditCheck {
	data, err := k.kubectl(ctx, "get", "serviceaccounts", "--all-namespaces", "-o", "json")
	if err != nil {
		return k.errCheck("k8s-sa-automount", "Default ServiceAccount Automount Check", err, opts)
	}

	var result struct {
		Items []struct {
			Metadata struct {
				Name      string `json:"name"`
				Namespace string `json:"namespace"`
			} `json:"metadata"`
			AutomountServiceAccountToken *bool `json:"automountServiceAccountToken"`
		} `json:"items"`
	}
	json.Unmarshal(data, &result)

	var issues []string
	for _, sa := range result.Items {
		if sa.Metadata.Name != "default" {
			continue
		}
		ns := sa.Metadata.Namespace
		if ns == "kube-system" || ns == "kube-public" || ns == "kube-node-lease" {
			continue
		}
		// nil means automount is enabled by default
		if sa.AutomountServiceAccountToken == nil || *sa.AutomountServiceAccountToken {
			issues = append(issues, ns)
		}
	}

	passed := len(issues) == 0
	sev := db.SeverityMedium
	evidence := "Default service accounts in all namespaces have automount disabled."
	if len(issues) > 0 {
		evidence = fmt.Sprintf("Default service accounts with automount enabled (set automountServiceAccountToken: false):\n%s",
			strings.Join(issues, "\n"))
	}

	return audit.AuditCheck{
		ID:       "k8s-sa-automount",
		Title:    "Default ServiceAccount Automount Disabled",
		Description: "Default service accounts should set automountServiceAccountToken: false",
		Passed:   passed,
		Severity: sev,
		Category: db.CategoryKubernetes,
		Evidence: evidence,
		Controls: k.mapper.Map(db.CategoryKubernetes, sev, opts.Frameworks),
	}
}

func (k *KubernetesAuditor) errCheck(id, title string, err error, opts audit.AuditOptions) audit.AuditCheck {
	return audit.AuditCheck{
		ID:       id,
		Title:    title,
		Passed:   false,
		Severity: db.SeverityMedium,
		Category: db.CategoryKubernetes,
		Evidence: fmt.Sprintf("Check could not run: %v", err),
		Controls: k.mapper.Map(db.CategoryKubernetes, db.SeverityMedium, opts.Frameworks),
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
