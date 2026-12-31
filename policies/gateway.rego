# METADATA
# title: OpsMesh governance gateway
# description: |
#   Decides allow / deny / require_approval for every MCP call and A2A message the gateway sees,
#   and who may decide a pending approval (protocol "approval": a human's CLI or the Slack relay).
#   Input: see docs/decision-log.md and gateway/app.py (Gateway.policy_input).
#   Output: {"decision": ..., "reasons": [...], "risk": "low" | "medium" | "high"}.
#   Any deny reason wins; then require_approval; then allow; anything else is denied by default.
package opsmesh.gateway

cfg := data.governance

# A setting a human changed at runtime (POST /policy/settings), pushed by the gateway; else data.json.
sod_enabled := data.opsmesh_runtime.approvals.separation_of_duties if {
	is_boolean(data.opsmesh_runtime.approvals.separation_of_duties)
} else := cfg.approvals.separation_of_duties

default decision := {"decision": "deny", "reasons": ["no rule allows this request"], "risk": "low"}

decision := {"decision": "deny", "reasons": sort(deny), "risk": risk} if count(deny) > 0

decision := {"decision": "require_approval", "reasons": sort(approval_reasons), "risk": risk} if {
	count(deny) == 0
	needs_approval
}

decision := {"decision": "allow", "reasons": sort(allow_reasons), "risk": risk} if {
	count(deny) == 0
	not needs_approval
	count(allow_reasons) > 0
}

# ---------- what the request is ----------

route_name := trim_prefix(input.route, "/mcp/") if input.protocol == "mcp"

route := cfg.routes[route_name]

is_call if {
	input.protocol == "mcp"
	input.method == "tools/call"
}

read_tool if {
	is_call
	input.tool in route.read
}

is_write if {
	is_call
	route.write[input.tool]
}

known_tool if read_tool

known_tool if is_write

is_apply if {
	is_write
	input.has_confirm_token == true
}

is_dry_run if {
	is_write
	not input.has_confirm_token
}

approved if input.approval.approved == true

needs_approval if {
	is_apply
	not approved
}

tool_scope := sprintf("mcp:%s:%s", [route_name, input.tool])

has_scope(scope) if {
	input.principal == "agent"
	scope in input.scopes
}

any_route_scope if {
	input.principal == "agent"
	some scope in input.scopes
	startswith(scope, sprintf("mcp:%s:", [route_name]))
}

is_discovery if {
	input.protocol == "mcp"
	input.method in {"server/discover", "tools/list"}
}

has_incident if {
	is_string(input.incident_id)
	input.incident_id != ""
}

needs_incident if is_call

needs_incident if {
	input.protocol == "a2a"
	input.method in {"SendMessage", "GetTask"}
}

a2a_peer_ok if {
	input.principal == "agent"
	sprintf("a2a:%s", [input.peer]) in input.scopes
}

a2a_peer_ok if {
	input.principal == "human"
	"investigate" in input.roles
	input.peer in cfg.a2a.human_peers
}

blast := cfg.blast_radius

# Always defined (null when missing), for messages: a deny rule must never vanish because a field is missing.
v(key) := object.get(input, key, null)

count_of(key) := object.get(object.get(input, "counters", {}), key, null)

identified if {
	input.principal in {"agent", "human", "relay"}
	is_string(input.agent)
	input.agent != ""
}

counters_known if {
	is_number(count_of("tool_calls"))
	is_number(count_of("a2a_messages"))
	is_number(count_of("applied_writes_incident"))
}

# Membership tests are helper rules: `not input.x in list` would silently not fire if x were missing.
namespace_allowed if input.namespace in cfg.namespaces

mcp_method_allowed if input.method in cfg.mcp_methods

write_agent if input.agent in cfg.write_agents

a2a_method_allowed if input.method in cfg.a2a.methods

# ---------- approvals: who may decide a pending change ----------

is_approval if input.protocol == "approval"

approve_call if {
	is_approval
	input.method == "approve"
}

relayed if {
	is_approval
	input.principal == "relay"
}

pending := object.get(input, "approval", {})

approver := object.get(input, "approver", {})

risk_rank := {"low": 0, "medium": 1, "high": 2}

on_allow_list if approver.on_allow_list == true

within_max_risk if risk_rank[pending.risk] <= risk_rank[approver.max_risk]

confirmed_target if pending.confirmed_target == true

relay_count_known if is_number(count_of("relay_approvals_last_hour"))

started_by_known if is_string(pending.started_by)

approver_is_starter if {
	started_by_known
	approver.human == pending.started_by
}

# A Slack user with no linked CLI identity: nobody can tell whether they started the incident.
approver_unlinked if not is_string(approver.human)

sod_applies if {
	approve_call
	sod_enabled == true
	pending.risk in cfg.approvals.separation_of_duties_risks
	started_by_known
}

approval_method_allowed if input.method in {"approve", "deny"}

# ---------- risk ----------

default risk := "low"

risk := pending.risk if {
	is_approval
	pending.risk in object.keys(risk_rank)
}

risk := route.write[input.tool].risk if is_apply

risk := "high" if {
	is_call
	not known_tool
}

# ---------- deny: any one of these is enough ----------

deny contains "the caller is not identified" if not identified

deny contains "the gateway sent no counters; failing closed" if not counters_known

deny contains "kill switch is on (stop): everything is denied" if input.kill_switch == "stop"

deny contains "kill switch is on (read-only): writes are denied" if {
	input.kill_switch == "read-only"
	is_write
}

deny contains msg if {
	input.namespace != null
	not namespace_allowed
	msg := sprintf("namespace %v is not allowed; only %s", [v("namespace"), concat(", ", cfg.namespaces)])
}

deny contains msg if {
	input.protocol == "mcp"
	not route
	msg := sprintf("unknown MCP route %v", [v("route")])
}

deny contains msg if {
	input.protocol == "mcp"
	not mcp_method_allowed
	msg := sprintf("MCP method %v is not allowed", [v("method")])
}

deny contains msg if {
	is_call
	route
	not known_tool
	msg := sprintf("unknown tool %v on %v", [v("tool"), v("route")])
}

deny contains msg if {
	is_call
	known_tool
	not has_scope(tool_scope)
	msg := sprintf("%v has no scope for %v on %v", [v("agent"), v("tool"), v("route")])
}

deny contains msg if {
	is_discovery
	route
	not any_route_scope
	msg := sprintf("%v has no scope on %v", [v("agent"), v("route")])
}

deny contains msg if {
	is_write
	not write_agent
	msg := sprintf("%v may not use write tools; only %s may", [v("agent"), concat(", ", cfg.write_agents)])
}

deny contains "no incident id: every tool call and A2A message must belong to an incident" if {
	needs_incident
	not has_incident
}

# Budgets: per agent per incident (tool calls), per incident (A2A messages).
deny contains msg if {
	is_call
	not approved
	limit := object.get(cfg.budgets.tool_calls_per_incident, input.agent, 0)
	input.counters.tool_calls >= limit
	msg := sprintf("budget: %v already made %v of its %v tool calls for incident %v", [v("agent"), count_of("tool_calls"), limit, v("incident_id")])
}

deny contains msg if {
	input.protocol == "a2a"
	input.method in cfg.a2a.counted_methods
	limit := cfg.budgets.a2a_messages_per_incident
	input.counters.a2a_messages >= limit
	msg := sprintf("budget: incident %v already used %v of its %v A2A messages", [v("incident_id"), count_of("a2a_messages"), limit])
}

# Blast radius: applied changes only (dry-runs change nothing).
deny contains msg if {
	is_apply
	input.counters.applied_writes_incident >= blast.applied_writes_per_incident
	msg := sprintf("blast radius: incident %v already had %v applied change(s); the limit is %v", [v("incident_id"), count_of("applied_writes_incident"), blast.applied_writes_per_incident])
}

deny contains msg if {
	is_apply
	since := input.counters.seconds_since_deployment_write
	is_number(since)
	since < blast.deployment_cooldown_s
	msg := sprintf("blast radius: %v/%v was changed %vs ago; wait %vs between changes", [v("namespace"), v("deployment"), since, blast.deployment_cooldown_s])
}

# A helper rule, not `not is_number(input.target.replicas_before)`: Rego binds a missing argument
# outside the negation, so that form would silently never fire.
replicas_before_known if is_number(input.target.replicas_before)

deny contains "blast radius: the current replica count is unknown, so the step size cannot be checked" if {
	is_apply
	input.tool == "scale_deployment"
	not replicas_before_known
}

deny contains msg if {
	is_apply
	input.tool == "scale_deployment"
	step := input.args.replicas - input.target.replicas_before
	step > blast.max_scale_step
	msg := sprintf("blast radius: scale_deployment may add at most %v replicas per step; this adds %v", [blast.max_scale_step, step])
}

deny contains "scale_deployment may only add replicas" if {
	is_apply
	input.tool == "scale_deployment"
	input.args.replicas <= input.target.replicas_before
}

deny contains "kill switch is on (read-only): writes are denied" if {
	input.kill_switch == "read-only"
	approve_call
}

deny contains msg if {
	is_approval
	not approval_method_allowed
	msg := sprintf("approval action %v is not allowed", [v("method")])
}

deny contains "only a human or the approval relay may decide a pending change" if {
	is_approval
	not input.principal in {"human", "relay"}
}

deny contains msg if {
	is_approval
	input.principal == "human"
	not "approve" in input.roles
	msg := sprintf("%v has no approve role", [v("agent")])
}

deny contains msg if {
	relayed
	not on_allow_list
	msg := sprintf("%v is not on the gateway's approver allow-list", [object.get(approver, "id", null)])
}

deny contains msg if {
	relayed
	approve_call
	on_allow_list
	not within_max_risk
	msg := sprintf("%v may approve up to %v risk; this change is %v", [object.get(approver, "id", null), object.get(approver, "max_risk", null), object.get(pending, "risk", null)])
}

deny contains msg if {
	relayed
	approve_call
	pending.risk in cfg.approvals.confirm_target_risks
	not confirmed_target
	msg := sprintf("a %v-risk change needs the deployment name typed to confirm", [object.get(pending, "risk", null)])
}

deny contains msg if {
	sod_applies
	approver_is_starter
	msg := sprintf("separation of duties: %v started incident %v, so another person must approve this %v-risk change", [object.get(pending, "started_by", null), v("incident_id"), object.get(pending, "risk", null)])
}

deny contains "separation of duties: this Slack user is not linked to a human identity in the allow-list, so it cannot be checked" if {
	sod_applies
	relayed
	approver_unlinked
}

deny contains "the gateway sent no relay counter; failing closed" if {
	relayed
	approve_call
	not relay_count_known
}

deny contains msg if {
	relayed
	approve_call
	input.counters.relay_approvals_last_hour >= cfg.approvals.relay_max_per_hour
	msg := sprintf("relay rate limit: %v approvals came from Slack in the last hour; the limit is %v", [count_of("relay_approvals_last_hour"), cfg.approvals.relay_max_per_hour])
}

deny contains msg if {
	input.protocol == "a2a"
	not a2a_method_allowed
	msg := sprintf("A2A method %v is not allowed", [v("method")])
}

deny contains msg if {
	input.protocol == "a2a"
	not a2a_peer_ok
	msg := sprintf("%v may not message %v", [v("agent"), v("peer")])
}

# ---------- require_approval ----------

approval_reasons contains msg if {
	needs_approval
	msg := sprintf("%v changes the cluster: a human must approve it (risk %v)", [v("tool"), risk])
}

# ---------- allow ----------

allow_reasons contains "read tool within the agent's scopes" if {
	read_tool
	has_scope(tool_scope)
}

allow_reasons contains "dry-run by the remediation agent: changes nothing" if {
	is_dry_run
	has_scope(tool_scope)
}

allow_reasons contains msg if {
	is_apply
	approved
	has_scope(tool_scope)
	msg := sprintf("approved by %v", [object.get(v("approval"), "approved_by", null)])
}

allow_reasons contains msg if {
	approve_call
	msg := sprintf("%v may approve this %v-risk change", [v("agent"), object.get(pending, "risk", null)])
}

allow_reasons contains msg if {
	is_approval
	input.method == "deny"
	msg := sprintf("%v may deny a pending change", [v("agent")])
}

allow_reasons contains "tool discovery within the agent's scopes" if {
	is_discovery
	any_route_scope
}

allow_reasons contains "A2A peer within the caller's scopes" if {
	input.protocol == "a2a"
	input.method in cfg.a2a.methods
	a2a_peer_ok
}
