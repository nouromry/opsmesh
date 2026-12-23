package opsmesh.gateway_test

import data.opsmesh.gateway.decision

# ---------- inputs ----------

counters := {"tool_calls": 0, "a2a_messages": 0, "applied_writes_incident": 0, "seconds_since_deployment_write": null}

metrics_scopes := [
	"mcp:metrics:list_services", "mcp:metrics:query_promql",
	"mcp:k8s-read:list_pods", "mcp:k8s-read:describe_deployment",
]

remediation_scopes := [
	"mcp:k8s:list_pods", "mcp:k8s:describe_deployment", "mcp:k8s:restart_deployment",
	"mcp:k8s:rollback_deployment", "mcp:k8s:scale_deployment", "mcp:k8s:patch_resources",
]

read_call := {
	"agent": "metrics-agent", "principal": "agent", "scopes": metrics_scopes, "roles": [],
	"protocol": "mcp", "route": "/mcp/metrics", "method": "tools/call", "tool": "list_services", "args": {},
	"has_confirm_token": false, "namespace": null, "deployment": null, "peer": null, "incident_id": "inc-1",
	"counters": counters, "kill_switch": "off", "time": "2026-12-23T10:00:00Z", "approval": null, "target": {},
}

k8s_read := object.union(read_call, {"route": "/mcp/k8s-read", "tool": "list_pods", "namespace": "shop"})

dry_run(tool, args) := object.union(read_call, {
	"agent": "remediation-agent", "scopes": remediation_scopes, "route": "/mcp/k8s", "tool": tool,
	"args": object.union({"name": "inventory", "namespace": "shop"}, args), "namespace": "shop",
	"deployment": "inventory",
})

apply(tool, args) := object.union(dry_run(tool, args), {"has_confirm_token": true, "target": {"replicas_before": 1}})

approved(req) := object.union(req, {"approval": {"approved": true, "approved_by": "alice", "id": "apr-1"}})

a2a(caller, peer) := object.union(read_call, {
	"agent": caller, "scopes": ["a2a:metrics-agent", "a2a:logs-agent", "a2a:remediation-agent"],
	"protocol": "a2a", "route": sprintf("/a2a/%s", [peer]), "method": "SendMessage", "tool": null, "peer": peer,
})

human_to(peer) := object.union(a2a("alice", peer), {"principal": "human", "scopes": [], "roles": ["investigate", "approve"]})

has_reason(d, text) if {
	some r in d.reasons
	contains(r, text)
}

# ---------- default deny ----------

test_empty_input_is_denied if {
	d := decision with input as {}
	d.decision == "deny"
	has_reason(d, "the caller is not identified")
}

test_unknown_protocol_falls_to_the_default_deny if {
	d := decision with input as object.union(read_call, {"protocol": "grpc"})
	d == {"decision": "deny", "reasons": ["no rule allows this request"], "risk": "low"}
}

test_unknown_route_is_denied if {
	d := decision with input as object.union(read_call, {"route": "/mcp/secrets"})
	d.decision == "deny"
	has_reason(d, "unknown MCP route /mcp/secrets")
}

test_unknown_mcp_method_is_denied if {
	d := decision with input as object.union(read_call, {"method": "resources/read"})
	has_reason(d, "MCP method resources/read is not allowed")
}

test_unknown_tool_is_denied_with_high_risk if {
	req := object.union(read_call, {"tool": "drop_database", "scopes": ["mcp:metrics:drop_database"]})
	d := decision with input as req
	d.decision == "deny"
	d.risk == "high"
	has_reason(d, "unknown tool drop_database")
}

# ---------- read tools ----------

test_read_tool_in_scope_is_allowed if {
	d := decision with input as read_call
	d == {"decision": "allow", "reasons": ["read tool within the agent's scopes"], "risk": "low"}
}

test_read_tool_outside_scopes_is_denied if {
	d := decision with input as object.union(read_call, {"tool": "compare_services"})
	has_reason(d, "metrics-agent has no scope for compare_services")
}

test_read_on_another_route_needs_that_route_scope if {
	d := decision with input as object.union(read_call, {"route": "/mcp/k8s", "tool": "list_pods", "namespace": "shop"})
	has_reason(d, "no scope for list_pods on /mcp/k8s")
}

test_k8s_read_in_shop_is_allowed if decision.decision == "allow" with input as k8s_read

test_namespace_outside_shop_is_denied if {
	d := decision with input as object.union(k8s_read, {"namespace": "kube-system"})
	d.decision == "deny"
	has_reason(d, "namespace kube-system is not allowed")
}

test_humans_cannot_call_tools if {
	d := decision with input as object.union(read_call, {"principal": "human", "roles": ["approve"]})
	has_reason(d, "no scope for list_services")
}

# ---------- discovery ----------

test_discovery_with_a_route_scope_is_allowed if {
	decision.decision == "allow" with input as object.union(read_call, {"method": "tools/list", "tool": null})
	decision.decision == "allow" with input as object.union(read_call, {"method": "server/discover", "tool": null})
}

test_discovery_without_a_route_scope_is_denied if {
	d := decision with input as object.union(read_call, {"method": "tools/list", "tool": null, "route": "/mcp/logs"})
	has_reason(d, "has no scope on /mcp/logs")
}

# ---------- writes: dry-run, approval tiers, approved ----------

test_dry_run_by_remediation_agent_is_allowed if {
	d := decision with input as dry_run("rollback_deployment", {})
	d.decision == "allow"
	has_reason(d, "dry-run")
}

test_write_by_another_agent_is_denied if {
	req := object.union(dry_run("restart_deployment", {}), {"agent": "metrics-agent", "scopes": ["mcp:k8s:restart_deployment"]})
	d := decision with input as req
	has_reason(d, "metrics-agent may not use write tools")
}

test_restart_needs_approval_medium if {
	d := decision with input as apply("restart_deployment", {})
	d.decision == "require_approval"
	d.risk == "medium"
}

test_scale_up_needs_approval_medium if {
	d := decision with input as apply("scale_deployment", {"replicas": 2})
	d.decision == "require_approval"
	d.risk == "medium"
}

test_rollback_needs_approval_high if {
	d := decision with input as apply("rollback_deployment", {})
	d == {"decision": "require_approval", "reasons": ["rollback_deployment changes the cluster: a human must approve it (risk high)"], "risk": "high"}
}

test_patch_resources_needs_approval_high if {
	d := decision with input as apply("patch_resources", {"memory_limit_mi": 256})
	d.decision == "require_approval"
	d.risk == "high"
}

test_approved_apply_is_allowed if {
	d := decision with input as approved(apply("rollback_deployment", {}))
	d.decision == "allow"
	has_reason(d, "approved by alice")
}

test_approved_apply_outside_shop_is_still_denied if {
	d := decision with input as approved(object.union(apply("rollback_deployment", {}), {"namespace": "kube-system"}))
	d.decision == "deny"
}

# ---------- blast radius ----------

test_second_applied_write_in_an_incident_is_denied if {
	req := object.union(apply("restart_deployment", {}), {"counters": object.union(counters, {"applied_writes_incident": 1})})
	d := decision with input as req
	d.decision == "deny"
	has_reason(d, "blast radius: incident inc-1 already had 1 applied change")
}

test_deny_wins_over_approval_even_when_approved if {
	req := object.union(approved(apply("restart_deployment", {})), {"counters": object.union(counters, {"applied_writes_incident": 1})})
	decision.decision == "deny" with input as req
}

test_deployment_cooldown if {
	recent := object.union(counters, {"seconds_since_deployment_write": 120})
	d := decision with input as object.union(apply("restart_deployment", {}), {"counters": recent})
	has_reason(d, "was changed 120s ago")
	later := object.union(counters, {"seconds_since_deployment_write": 601})
	decision.decision == "require_approval" with input as object.union(apply("restart_deployment", {}), {"counters": later})
}

test_scale_by_more_than_two_is_denied if {
	d := decision with input as apply("scale_deployment", {"replicas": 4})
	has_reason(d, "at most 2 replicas per step; this adds 3")
}

test_scale_down_is_denied if {
	req := object.union(apply("scale_deployment", {"replicas": 1}), {"target": {"replicas_before": 2}})
	d := decision with input as req
	has_reason(d, "may only add replicas")
}

test_scale_with_unknown_current_replicas_is_denied if {
	d := decision with input as object.union(object.remove(apply("scale_deployment", {"replicas": 2}), ["target"]), {"target": {}})
	has_reason(d, "current replica count is unknown")
}

# ---------- budgets ----------

test_tool_call_budget if {
	at_limit := object.union(counters, {"tool_calls": 12})
	d := decision with input as object.union(read_call, {"counters": at_limit})
	d.decision == "deny"
	has_reason(d, "budget: metrics-agent already made 12 of its 12 tool calls")
	decision.decision == "allow" with input as object.union(read_call, {"counters": object.union(counters, {"tool_calls": 11})})
}

test_unknown_agent_has_no_budget if {
	d := decision with input as object.union(read_call, {"agent": "rogue-agent"})
	has_reason(d, "budget: rogue-agent already made 0 of its 0 tool calls")
}

test_a2a_message_budget if {
	d := decision with input as object.union(a2a("incident-commander", "metrics-agent"), {"counters": object.union(counters, {"a2a_messages": 12})})
	has_reason(d, "already used 12 of its 12 A2A messages")
}

# ---------- kill switch ----------

test_kill_switch_stop_denies_reads if {
	d := decision with input as object.union(read_call, {"kill_switch": "stop"})
	has_reason(d, "kill switch is on (stop)")
	decision.decision == "deny" with input as object.union(a2a("incident-commander", "metrics-agent"), {"kill_switch": "stop"})
}

test_kill_switch_read_only_denies_writes_but_not_reads if {
	d := decision with input as object.union(dry_run("restart_deployment", {}), {"kill_switch": "read-only"})
	has_reason(d, "kill switch is on (read-only)")
	decision.decision == "deny" with input as object.union(approved(apply("restart_deployment", {})), {"kill_switch": "read-only"})
	decision.decision == "allow" with input as object.union(k8s_read, {"kill_switch": "read-only"})
}

# ---------- incident id ----------

test_tool_calls_and_messages_need_an_incident if {
	d := decision with input as object.union(read_call, {"incident_id": null})
	has_reason(d, "no incident id")
	decision.decision == "deny" with input as object.union(a2a("incident-commander", "logs-agent"), {"incident_id": ""})
	decision.decision == "allow" with input as object.union(read_call, {"method": "tools/list", "tool": null, "incident_id": null})
}

# ---------- A2A ----------

test_commander_may_message_specialists if decision.decision == "allow" with input as a2a("incident-commander", "logs-agent")

test_specialist_may_not_message_sideways if {
	req := object.union(a2a("metrics-agent", "logs-agent"), {"scopes": metrics_scopes})
	d := decision with input as req
	has_reason(d, "metrics-agent may not message logs-agent")
}

test_human_may_reach_only_the_commander if {
	decision.decision == "allow" with input as human_to("incident-commander")
	decision.decision == "deny" with input as human_to("remediation-agent")
}

test_human_needs_the_investigate_role if {
	decision.decision == "deny" with input as object.union(human_to("incident-commander"), {"roles": ["approve"]})
}

test_unknown_a2a_method_is_denied if {
	d := decision with input as object.union(a2a("incident-commander", "metrics-agent"), {"method": "SendStreamingMessage"})
	has_reason(d, "A2A method SendStreamingMessage is not allowed")
}

test_card_fetch_needs_the_peer_scope if {
	decision.decision == "allow" with input as object.union(a2a("incident-commander", "metrics-agent"), {"method": "agent/card", "incident_id": null})
	req := object.union(a2a("logs-agent", "metrics-agent"), {"method": "agent/card", "scopes": []})
	decision.decision == "deny" with input as req
}

# ---------- missing fields never turn a deny into an allow ----------

test_missing_fields_are_denied if {
	no_agent := object.remove(dry_run("restart_deployment", {}), ["agent"])
	has_reason(decision, "may not use write tools") with input as no_agent
	no_method := object.remove(read_call, ["method"])
	has_reason(decision, "MCP method") with input as no_method
	no_a2a_method := object.remove(a2a("incident-commander", "metrics-agent"), ["method"])
	has_reason(decision, "A2A method") with input as no_a2a_method
	decision.decision == "deny" with input as object.remove(read_call, ["scopes"])
	decision.decision == "deny" with input as object.remove(read_call, ["principal"])
	decision.decision == "deny" with input as object.remove(read_call, ["counters"])
}
