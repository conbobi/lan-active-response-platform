# Graph Report - workspace  (2026-12-08)

## Corpus Check
- cluster-only mode — file stats not available

## Summary
- 7290 nodes · 23654 edges · 245 communities (172 shown, 73 thin omitted)
- Extraction: 90% EXTRACTED · 10% INFERRED · 0% AMBIGUOUS · INFERRED: 2387 edges (avg confidence: 0.91)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `5f9fdfb4`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- react
- firewall_control.py
- test_vuln_assessment.py
- ResponseAction
- vulnIntel.js
- api.js
- Command
- AIAnalysisTab.jsx
- risk_analyst.py
- typing
- main.cpp
- hashlib
- PolicyEngineService
- Blocklist
- json
- Agent
- AgentGroupService
- Base
- access_control.py
- Incident
- web_compromise.py
- Dashboard.jsx
- os
- threat_memory.py
- ThreatIntelligenceService
- ReasoningTracePanel.jsx
- get
- test_vuln_intel.py
- ai_triage_service.py
- commands/__init__.py
- pathlib
- rule_assistant.py
- package.json
- RuleEngine
- ProcessInfo
- monitor.py
- App.jsx
- IntelHttpClient
- rule_router.py
- correlation.py
- ai/decision_trace.py
- database.py
- asyncio
- rules.py
- NetworkFirewallTab.jsx
- assessment.py
- pattern_engine.py
- response_assist_router.py
- threat_memory_router.py
- incident_service.py
- IncidentService
- post
- schemas/__init__.py
- NotificationService
- .put
- response/containment.py
- software.py
- test_ai_agent_pipeline.py
- agent/agent.py
- app/main.py
- network_service.py
- YaraService
- AITriageService
- validation_service.py
- test_http_response_assist.py
- ProcessChainRuleService
- WebAccessLog
- test_triage_knowledge_cache.py
- Flow
- ProcessGroupService
- software_inventory.py
- psutil
- test_network_shell_evidence.py
- _require
- test_response_plan.py
- auth_service.py
- analysis_cache.py
- test_jwt_auth_and_sessions.py
- test_knowledge_base.py
- test_network_attribution_and_beaconing.py
- RiskScoreRecord
- as_utc
- SettingService
- behavior_evidence.py
- logging
- test_threat_memory.py
- orchestrator.py
- test_harvest_clarification.py
- test_uat_new_attack_rules.py
- win_agent_minimal.py
- ContainmentPanel.jsx
- sync_knowledge.py
- actions
- report_service.py
- AIAnalysis
- test_analysis_cache.py
- network_security.py
- Event
- test_sigma_web_shell_e2e.py
- create_default_registry
- test_containment.py
- levels
- vps_up.sh
- sys
- agent_ws.py
- ProcessTree.jsx
- IncidentSeverity
- Any
- levels
- actions
- actions
- WhitelistService
- test_network_module.py
- levels
- levels
- levels
- Outbox
- run_turn
- ConnectionTracker
- ProcEventListener
- levels
- RiskAssessmentService
- RiskRule
- inventory.py
- test_risk_rules.py
- httpx
- risk.js
- sigma_runtime.py
- test_web_compromise_telemetry.py
- response_plan.py
- build_alert_context
- test_reasoning_orchestrator.py
- web_log_monitor.py
- AppException
- auth_router.py
- dns_tunneling_rule.py
- FileIntegrityMonitor
- KnowledgeBase
- ProcessChainRule
- dns_sniffer.py
- find_similar
- AbstractRepository
- .evaluate
- clean_markup
- actions.js
- IncidentTimelineService
- test_ai_soc_studio.py
- detect_network_shell
- KnowledgeChunk
- LockManager
- ConnectionManager
- manager
- test_auth_burst_delivery.py
- test_firewall_owned_state.py
- frontend
- settings.js
- MITREKnowledgeBase
- WebAttackRule
- collect_process_info
- get_process_list
- YaraScanner
- db
- SystemSetting
- CacheMetrics
- test_mutating_api_authorization.py
- test_response_proposal_routing.py
- benchmark_ai_triage.py
- build_nist
- policies.js
- AnalysisSummary.jsx
- services
- healthcheck
- WhitelistRepository
- ollama
- DetectionRule
- test/conftest.py
- cloudflared
- ActionPlan.jsx
- AgentHistoryRepository
- helpers.py
- network_connection_rule.py
- DashboardConnectionManager
- Settings
- delete_incident
- CpuSpikeRule
- MassFileModificationRule
- ShadowCopyRule
- f7a8b9c0d1e2_add_vuln_intel.py
- InjectionRule
- LateralMovementRule
- LivingOffLandRule
- test_yara_match_rule
- setup_vps.sh
- demo_fim.sh
- demo_process_tree.sh
- demo_reconnect.sh
- malware_sim/test_c2_communication.sh
- malware_sim/test_cpu_spike.sh
- malware_sim/test_credential_dumping.sh
- malware_sim/test_file_changes.sh
- malware_sim/test_injection.sh
- malware_sim/test_lateral_movement.sh
- malware_sim/test_living_off_land.sh
- malware_sim/test_mass_file_modification.sh
- malware_sim/test_network_connection.sh
- malware_sim/test_process_chain.sh
- malware_sim/test_registry.sh
- malware_sim/test_shadow_copy.sh
- malware_sim/test_suspicious_process.sh
- scripts/test_c2_communication.sh
- scripts/test_cpu_spike.sh
- scripts/test_credential_dumping.sh
- scripts/test_file_changes.sh
- scripts/test_injection.sh
- scripts/test_lateral_movement.sh
- scripts/test_living_off_land.sh
- scripts/test_mass_file_modification.sh
- scripts/test_network_connection.sh
- scripts/test_process_chain.sh
- scripts/test_registry.sh
- scripts/test_shadow_copy.sh
- scripts/test_suspicious_process.sh
- deploy_to_vps.sh
- syn_flood.sh
- demo_network_traffic.sh
- malware_sim/run_all_tests.sh
- verify_refactor.sh
- scripts/run_all_tests.sh
- manager

## God Nodes (most connected - your core abstractions)
1. `Incident` - 234 edges
2. `Base` - 171 edges
3. `react` - 158 edges
4. `Agent` - 148 edges
5. `Button()` - 118 edges
6. `get()` - 112 edges
7. `react-icons` - 100 edges
8. `Command` - 97 edges
9. `post()` - 95 edges
10. `ResponseAction` - 85 edges

## Surprising Connections (you probably didn't know these)
- `env()` --calls--> `FakeNft`  [INFERRED]
  manager/app/test/test_access_control.py → agent/test_ip_blocklist.py
- `test_web_log_monitor_preserves_timestamp_and_drops_credentials()` --uses--> `WebLogMonitor`  [INFERRED]
  manager/app/test/test_web_attack_rule.py → agent/web_log_monitor.py
- `test_agent_yara_scanner()` --uses--> `YaraScanner`  [INFERRED]
  manager/app/test/test_yara_rule_and_scanner.py → agent/yara_scanner.py
- `guarded_app()` --calls--> `install_guard()`  [INFERRED]
  manager/app/test/test_http_response_assist.py → agent/vulnerable_web/response_guard.py
- `ensure_ai_run_schema()` --calls--> `inspect()`  [INFERRED]
  manager/app/initializers/init_db.py → agent/file_containment.py

## Import Cycles
- None detected.

## Communities (245 total, 73 thin omitted)

### Community 0 - "react"
Cohesion: 0.06
Nodes (96): addAgentToGroup(), createGroup(), deleteGroup(), executeGroupAction(), getAgentGroups(), getGroup(), getGroupActions(), listGroups() (+88 more)

### Community 1 - "firewall_control.py"
Cohesion: 0.05
Nodes (85): _isolation_addresses(), scoped_isolation(), _apply(), apply_worker(), approve(), _boot(), _capture(), _check_recovery_units() (+77 more)

### Community 2 - "test_vuln_assessment.py"
Cohesion: 0.07
Nodes (74): VulnAssessment, job(), load_run_trace(), after_inventory(), run_assessment(), test_capture(), with_software(), agent_module() (+66 more)

### Community 3 - "ResponseAction"
Cohesion: 0.05
Nodes (34): ConflictError, FlappingCooldownError, NotFoundError, ResponseAction, ResponseActionRepository, create_and_apply_action(), _enforce_operator(), get_action_audit_logs() (+26 more)

### Community 4 - "vulnIntel.js"
Cohesion: 0.04
Nodes (93): ASSESSMENT_STATE_LABELS, CLASS_COLORS, CLASS_LABELS, COMPONENT_STATUS_LABELS, EXPOSURE_LABELS, getAgentSoftware(), getAgentVulnStatus(), getSoftwareComponent() (+85 more)

### Community 5 - "api.js"
Cohesion: 0.04
Nodes (60): api, createCommand(), getCommands(), mapCommand(), retryCommand(), createDetectionRule(), deleteDetectionRule(), getDetectionRules() (+52 more)

### Community 6 - "Command"
Cohesion: 0.06
Nodes (30): BadRequestError, is_reserved_action(), Command, CommandRepository, launch_syn_flood(), acknowledge_command(), create_command(), get_command() (+22 more)

### Community 7 - "AIAnalysisTab.jsx"
Cohesion: 0.05
Nodes (80): getActionAuditLogs(), applyAISuggestion(), dismissAISuggestion(), getAIAnalysis(), getIncidentTimeline(), rateAIAnalysis(), suggestAIResponse(), requestSignIn() (+72 more)

### Community 8 - "risk_analyst.py"
Cohesion: 0.05
Nodes (48): chat_prompt(), generate_json(), GenerationError, raw_generate(), Alternative, Certainty, CheckResult, Claim (+40 more)

### Community 9 - "typing"
Cohesion: 0.07
Nodes (22): upgrade(), upgrade(), upgrade(), downgrade(), _tables(), upgrade(), upgrade(), downgrade() (+14 more)

### Community 10 - "main.cpp"
Cohesion: 0.05
Nodes (53): BuildAck(), BuildHeartbeat(), BuildProcessList(), BuildTelemetry(), CollectNetwork(), CollectProcesses(), CommandResult, error_message (+45 more)

### Community 11 - "hashlib"
Cohesion: 0.05
Nodes (51): params(), test_child_ignoring_sigterm_is_killed_and_the_whole_tree_exits(), assign_observation_id(), check_lab_cooldown(), dashboard(), get_client_ip(), index(), init_db() (+43 more)

### Community 12 - "PolicyEngineService"
Cohesion: 0.05
Nodes (25): ResponsePolicy, ResponsePolicyRepository, create_policy(), delete_policy(), evaluate_policy(), get_policy(), list_policies(), policy_access() (+17 more)

### Community 13 - "Blocklist"
Cohesion: 0.05
Nodes (23): read(), Blocklist, blocklist(), FakeNft, new_id(), test_block_adds_owned_rules_on_both_directions_and_verifies_them(), test_invalid_targets(), test_live_nftables_block_counts_dropped_packets_and_unblock_restores() (+15 more)

### Community 14 - "json"
Cohesion: 0.06
Nodes (48): atomic_json(), collect_events(), file_events(), journal_events(), parse_firewall_event(), state_directory(), bind_scope(), _endpoint() (+40 more)

### Community 15 - "Agent"
Cohesion: 0.05
Nodes (30): AgentNotFoundError, Agent, AgentRepository, agent_heartbeat(), cleanup_offline_agents(), create_agent(), delete_agent(), get_agent() (+22 more)

### Community 16 - "AgentGroupService"
Cohesion: 0.05
Nodes (25): AgentGroup, AgentGroupMember, AgentGroupRepository, add_agents_to_group(), create_agent_group(), delete_agent_group(), execute_batch_group_action(), get_agent_group_detail() (+17 more)

### Community 17 - "Base"
Cohesion: 0.10
Nodes (13): _now(), Base, TimestampMixin, ContainmentEvent, _utcnow(), IntelAuditLog, IntelSettings, PackageQueryCache (+5 more)

### Community 18 - "access_control.py"
Cohesion: 0.08
Nodes (59): IpBlock, IpBlockEvent, IpUnblock, approve_block(), _auth(), _block(), BlockRequest, check_block() (+51 more)

### Community 19 - "Incident"
Cohesion: 0.06
Nodes (52): Incident, PatternAssessment, assess(), _default_kb(), related_host_evidence(), to_dict(), plain(), _unmatched() (+44 more)

### Community 20 - "web_compromise.py"
Cohesion: 0.07
Nodes (48): ProcessInstance, process_history_lineage(), process_history_search(), _float(), instance_id(), _int(), _iso(), lineage() (+40 more)

### Community 21 - "Dashboard.jsx"
Cohesion: 0.07
Nodes (54): cleanupOfflineAgents(), deleteAgent(), getAgentHistory(), getAgents(), isolateAgent(), mapAgent(), mapStatus(), unisolateAgent() (+46 more)

### Community 22 - "os"
Cohesion: 0.07
Nodes (34): check_path(), FileContainmentError, inspect(), _iso(), _open_regular(), _owner(), processes_using(), quarantine() (+26 more)

### Community 23 - "threat_memory.py"
Cohesion: 0.06
Nodes (43): arg(), after(), ThreatMemory, ThreatMemoryEvent, _base(), behavior_features(), build_fingerprint(), canonical() (+35 more)

### Community 24 - "ThreatIntelligenceService"
Cohesion: 0.06
Nodes (20): ThreatFeed, ThreatIndicator, ThreatFeedRepository, ThreatIndicatorRepository, check_threat_indicator(), create_threat_feed(), delete_threat_feed(), list_indicators() (+12 more)

### Community 25 - "ReasoningTracePanel.jsx"
Cohesion: 0.07
Nodes (55): BASE_URL, harvestRule(), askRiskAnalyst(), getRunTrace(), listAnalysisRuns(), listQuestionRuns(), runAnalysis(), startRuleAssistantRun() (+47 more)

### Community 26 - "get"
Cohesion: 0.07
Nodes (41): get_ai_metrics(), HostWeakness, NetworkRepository, flow_detail(), protocols(), suspicious_connections(), top_talkers(), agent_software() (+33 more)

### Community 27 - "test_vuln_intel.py"
Cohesion: 0.06
Nodes (42): VulnFinding, build_markdown(), code(), _cvss(), md(), _sources(), _when(), by_key() (+34 more)

### Community 28 - "ai_triage_service.py"
Cohesion: 0.07
Nodes (48): _activity_fact(), _analysis_fields(), fallback_verdict(), prepare_prompt(), render(), PreparedPrompt, PromptBudgetError, _vn_time() (+40 more)

### Community 29 - "commands/__init__.py"
Cohesion: 0.06
Nodes (26): BaseCommand, InspectFileCommand, QuarantineFileCommand, RestoreFileCommand, _run(), BlockIpCommand, apply(), _blocklist() (+18 more)

### Community 30 - "pathlib"
Cohesion: 0.06
Nodes (25): read_process(), _safe(), test_ufw_enable_and_rollback_preserve_access_in_private_namespaces(), backend(), check(), SpaFiles, backend(), check() (+17 more)

### Community 31 - "rule_assistant.py"
Cohesion: 0.07
Nodes (38): apply_answer(), apply_scenario(), _auto_title(), _bare_parent(), _base(), blank_intent(), _broad_child(), _child_values() (+30 more)

### Community 32 - "package.json"
Cohesion: 0.05
Nodes (59): dependencies, axios@^1.19.0, chart.js@^4.5.1, cytoscape@^3.34.1, cytoscape-dagre@^4.0.0, framer-motion@^13.1.0, react@^19.2.8, react-chartjs-2@^5.3.1 (+51 more)

### Community 33 - "RuleEngine"
Cohesion: 0.07
Nodes (24): RuleMonitorHit, process_identity(), socket_key(), is_safe_process(), is_generic_network_match(), is_reverse_shell_match(), is_suspicious_for_t1071(), match_endpoint_telemetry() (+16 more)

### Community 34 - "ProcessInfo"
Cohesion: 0.05
Nodes (16): ProcessInfo, ProcessInfoRepository, _enforce_operator(), get_process_detail(), get_process_tree(), get_suspicious_processes(), kill_agent_process(), kill_agent_process_tree() (+8 more)

### Community 35 - "monitor.py"
Cohesion: 0.09
Nodes (36): IntelRecord, IntelSyncRun, KevEntry, VulnFindingHistory, query_ecosystems(), alertable(), apply_retention(), assess_agent() (+28 more)

### Community 36 - "App.jsx"
Cohesion: 0.08
Nodes (38): bootstrapAuth(), loginWithPassword(), logoutSession(), refreshAccessToken(), clearAuthSession(), listeners, notify(), readSession() (+30 more)

### Community 37 - "IntelHttpClient"
Cohesion: 0.08
Nodes (24): _best_cvss(), content_hash(), cpe_name(), fetch_kev_catalog(), fetch_recent_cves(), get_osv_record(), IntelDataError, lookup_cve() (+16 more)

### Community 38 - "rule_router.py"
Cohesion: 0.07
Nodes (18): Rule, RuleRepository, create_detection_rule(), create_rule(), delete_detection_rule(), delete_rule(), get_detection_rule(), get_rule() (+10 more)

### Community 39 - "correlation.py"
Cohesion: 0.08
Nodes (32): advisory_url(), _base_steps(), Candidate, _candidate(), correlate(), _cpe_candidate(), cpe_hits(), _cpe_step() (+24 more)

### Community 40 - "ai/decision_trace.py"
Cohesion: 0.10
Nodes (23): job(), AIDecisionTraceEvent, _record_no_match(), scope(), _as_utc(), extract_risk_explanation(), _extract_verdict_text(), fetch_events_after() (+15 more)

### Community 41 - "database.py"
Cohesion: 0.06
Nodes (14): do_run_migrations(), run_async_migrations(), run_migrations_online(), AgentBaseline, AgentHistory, AgentBaselineRepository, periodic_ml_retrain(), MLAnomalyResult (+6 more)

### Community 42 - "asyncio"
Cohesion: 0.07
Nodes (30): command, auth(), change_password(), create_admin(), _run(), create_user(), _run(), disable_user() (+22 more)

### Community 43 - "rules.py"
Cohesion: 0.08
Nodes (30): activate_rule(), ActivateRequest, AssistantAnswer, AssistantCreateRequest, AssistantRequest, disable_rule(), engine_support(), get_rule_detail() (+22 more)

### Community 44 - "NetworkFirewallTab.jsx"
Cohesion: 0.08
Nodes (43): agentNetworkPath(), applyAgentFirewallAction(), getAgentNetwork(), getFlowDetail(), getProtocols(), getSuspiciousConnections(), getTopTalkers(), networkAuth() (+35 more)

### Community 45 - "assessment.py"
Cohesion: 0.11
Nodes (34): HostInventory, InventoryRequest, list_agents(), request_inventory(), periodic_vuln_intel_sync(), active_request(), agent_status(), assessment_view() (+26 more)

### Community 46 - "pattern_engine.py"
Cohesion: 0.11
Nodes (41): AttackMapping, _assess(), attack_mappings(), auth_failures_observed(), _behavior_facts(), _behavior_refs(), brute_force_criteria_met(), correlated_tool_requests() (+33 more)

### Community 47 - "response_assist_router.py"
Cohesion: 0.08
Nodes (35): is_enrolled(), _batch_item(), BatchActionRequest, BatchProposalRequest, _blocking_actions(), detail(), EmptyRequest, mock_mode() (+27 more)

### Community 48 - "threat_memory_router.py"
Cohesion: 0.07
Nodes (25): AIAnalysisRun, analysis_source(), ask_risk_analyst(), job(), _auth(), _authorize_run(), change_memory(), _format_sse_event() (+17 more)

### Community 49 - "incident_service.py"
Cohesion: 0.11
Nodes (25): agent_health(), AgentActivity, IncidentRepository, open_incident_filter(), get_dashboard_summary(), attach_incident_activity(), incident_activity(), observation_expiry() (+17 more)

### Community 50 - "IncidentService"
Cohesion: 0.07
Nodes (17): InsufficientEvidenceError, create_incident(), get_incident(), list_incident_notes(), update_incident(), IncidentCreate, IncidentUpdate, scan_title() (+9 more)

### Community 51 - "post"
Cohesion: 0.08
Nodes (26): add_incident_note(), apply_ai_suggestion(), assign_incident(), authenticated_actor(), bulk_delete_incidents(), bulk_resolve_incidents(), close_incident(), contain_incident() (+18 more)

### Community 52 - "schemas/__init__.py"
Cohesion: 0.10
Nodes (26): ActionAuditLogResponse, Config, AgentHistoryOut, AutoRollbackSettingRequest, AutoRollbackSettingResponse, ORMBaseModel, EventCreate, EventOut (+18 more)

### Community 53 - "NotificationService"
Cohesion: 0.08
Nodes (12): NotificationConfig, NotificationLog, NotificationRepository, create_notification_config(), discord_webhook(), list_notification_configs(), list_notification_logs(), telegram_webhook() (+4 more)

### Community 54 - ".put"
Cohesion: 0.10
Nodes (24): AIAnalysisCache, AnalysisCache, AnalysisKey, cache_stats(), sha256_hex(), _utc(), key(), test_accepts_validated_dataclass() (+16 more)

### Community 55 - "response/containment.py"
Cohesion: 0.11
Nodes (37): ContainmentAction, ActionRequest, decide(), _incident(), overview(), ReasonBody, request_action(), render() (+29 more)

### Community 56 - "software.py"
Cohesion: 0.10
Nodes (32): SoftwareComponent, assess(), _build(), _cid(), _cmp(), component_status(), coverage_for(), coverage_table() (+24 more)

### Community 57 - "test_ai_agent_pipeline.py"
Cohesion: 0.09
Nodes (29): AIClient, TriageQueue, test_a_port_alone_does_not_justify_shell_or_t1071(), test_ai_client_keeps_override_and_strict_result(), test_allowlisted_shell_uses_shadow_and_ambiguous_holders_use_multi_phase(), test_complex_job_only_passes_validated_structured_assessment(), test_dashboard_regenerate_get_rate_and_websocket(), test_prompt_neutralizes_roles_and_compacts_only_copies() (+21 more)

### Community 58 - "agent/agent.py"
Cohesion: 0.07
Nodes (27): collect_registry_changes(), collect_stats(), execute_command(), get_container_cpu_percent(), get_container_disk_percent(), get_container_memory_percent(), get_ip_address(), get_mac_address() (+19 more)

### Community 59 - "app/main.py"
Cohesion: 0.06
Nodes (21): get_db(), get_pool_status(), default_outcome(), error_body(), analyst_write(), app_exception_handler(), health(), http_exception_handler() (+13 more)

### Community 60 - "network_service.py"
Cohesion: 0.10
Nodes (32): authenticate_agent(), NetworkSnapshot, access_anomalies(), firewall_action(), network_command_status(), _network_online(), network_probe(), network_section() (+24 more)

### Community 61 - "YaraService"
Cohesion: 0.09
Nodes (15): YaraRule, YaraRuleRepository, create_yara_rule(), delete_yara_rule(), get_rules_bundle(), list_yara_rules(), trigger_yara_scan(), update_yara_rule() (+7 more)

### Community 62 - "AITriageService"
Cohesion: 0.06
Nodes (20): _run_ai(), AITriageService, _kb_version(), memory_versions(), _NoFlight, triage_cache_key(), _version(), evidence_version() (+12 more)

### Community 63 - "validation_service.py"
Cohesion: 0.08
Nodes (16): expected_product(), process_context(), validate_selection(), web_shell_context(), web_shell_problems(), check(), HarvestService, sigma_output_schema() (+8 more)

### Community 64 - "test_http_response_assist.py"
Cohesion: 0.07
Nodes (21): LabWaf, NetworkOperator, NetworkSSHProbe, env(), trace_env(), guarded_app(), lab(), model() (+13 more)

### Community 65 - "ProcessChainRuleService"
Cohesion: 0.10
Nodes (12): init_db(), ProcessChainRule, ProcessChainRuleRepository, create_process_chain_rule(), delete_process_chain_rule(), get_process_chain_rule(), list_process_chain_rules(), update_process_chain_rule() (+4 more)

### Community 66 - "WebAccessLog"
Cohesion: 0.06
Nodes (15): AuthEvent, WebAccessLog, AuthEventRepository, WebAccessLogRepository, annotate_directions(), _port(), source_activity(), _tool() (+7 more)

### Community 67 - "test_triage_knowledge_cache.py"
Cohesion: 0.09
Nodes (21): enrich_rule_mapping(), _excerpt(), retrieve_references(), _risk_mapping(), _rule_hash(), _technique_chunk(), _validated_ids(), Route (+13 more)

### Community 68 - "Flow"
Cohesion: 0.09
Nodes (12): Flow, FlowRepository, check_agent_beaconing(), create_flow(), get_flow(), get_traffic_stats(), list_flows(), FlowCreate (+4 more)

### Community 69 - "ProcessGroupService"
Cohesion: 0.12
Nodes (14): ProcessGroup, ProcessGroupRepository, create_process_group(), delete_process_group(), get_process_group(), list_process_groups(), update_process_group(), ProcessGroupBase (+6 more)

### Community 70 - "software_inventory.py"
Cohesion: 0.09
Nodes (23): apt_lists_updated_at(), collect(), list_dpkg_packages(), owners(), parse_source(), read_os_release(), running_executables(), _variants() (+15 more)

### Community 71 - "psutil"
Cohesion: 0.08
Nodes (20): _ancestry(), collect_connections(), _descendants(), _exe_stem(), _optional(), _primary_holder(), _process(), socket_holders() (+12 more)

### Community 72 - "test_network_shell_evidence.py"
Cohesion: 0.09
Nodes (17): ensure_network_evidence_columns(), ActionAuditLog, ActionAuditLogRepository, IncidentOut, ActionAuditLogService, database(), DatabaseSession, event() (+9 more)

### Community 73 - "_require"
Cohesion: 0.09
Nodes (31): _ancestors(), catalog(), _check_graph(), visit(), _keys(), load_patterns(), load_playbooks(), PatternSchemaError (+23 more)

### Community 74 - "test_response_plan.py"
Cohesion: 0.11
Nodes (23): choose_candidate(), observed_request(), seed_probe(), test_conflicting_leases_restart_and_expiry(), test_flask_auth_incident_uses_application_failures(), test_grant_correlation(), test_http_effect_over_loopback(), test_manager_actions() (+15 more)

### Community 75 - "auth_service.py"
Cohesion: 0.13
Nodes (22): _run(), _run(), SocRefreshSession, SocUser, SocUserAgentScope, _utcnow(), _as_utc(), authenticate_user() (+14 more)

### Community 76 - "analysis_cache.py"
Cohesion: 0.07
Nodes (23): CachedAnalysis, canonical_json(), _endpoint_segment(), _feature_set(), find_state_keys(), _is_opaque(), _is_secret_key(), _is_state_key() (+15 more)

### Community 77 - "test_jwt_auth_and_sessions.py"
Cohesion: 0.10
Nodes (18): SocAuthAuditLog, active_signing_key(), create_access_token(), decode_access_token(), key_for_kid(), uses_ephemeral_key(), _bearer(), jwt_lab() (+10 more)

### Community 78 - "test_knowledge_base.py"
Cohesion: 0.07
Nodes (17): kb_version(), query_terms(), _fixture_inputs(), manifest(), records(), test_broken_match_expression_is_detected(), test_brute_force_maps_to_t1110(), test_build_is_deterministic_on_fixtures() (+9 more)

### Community 79 - "test_network_attribution_and_beaconing.py"
Cohesion: 0.11
Nodes (10): NetworkReputationService, BeaconingDetectionService, HttpBeaconingRule, test_beaconing_interval_analysis(), test_http_beaconing_rule_evaluation(), test_manager_ip_ignored_in_beaconing(), test_2_independent_periodic_connections_triggers_beaconing(), test_3_microsoft_as8075_contextual_enrichment_not_whitelist() (+2 more)

### Community 80 - "RiskScoreRecord"
Cohesion: 0.09
Nodes (12): RiskScoreRecord, RiskScoreRepository, get_agent_risk_history(), get_agent_risk_scores(), get_agent_risk_summary(), verify_phase2(), _parse_factors(), evaluate_detection_rules() (+4 more)

### Community 81 - "as_utc"
Cohesion: 0.10
Nodes (17): as_utc(), _attack_window(), _child_item(), _epoch(), _first_stamp(), _flow_item(), is_web_app_process(), _iso() (+9 more)

### Community 82 - "SettingService"
Cohesion: 0.12
Nodes (9): get_auto_rollback_settings(), get_file_changes_thresholds(), get_risk_thresholds(), get_system_setting(), list_system_settings(), update_file_changes_thresholds(), update_risk_thresholds(), update_system_setting() (+1 more)

### Community 83 - "behavior_evidence.py"
Cohesion: 0.15
Nodes (23): address(), app_observation(), evidence_ids(), http_fields(), observed_time(), _pid(), signature_indicators(), stable_id() (+15 more)

### Community 84 - "logging"
Cohesion: 0.13
Nodes (6): check_agent_kill_protection(), is_agent_process(), Scheduler, start_background_tasks(), test_check_agent_kill_protection(), test_is_agent_process_detection()

### Community 85 - "test_threat_memory.py"
Cohesion: 0.18
Nodes (26): local_triage_db(), infer(), slow(), test_stale_verdict_is_discarded_and_regenerate_returns_fresh_api_row(), generate(), triage_output(), count(), fingerprint() (+18 more)

### Community 86 - "orchestrator.py"
Cohesion: 0.10
Nodes (3): _BeatingRecorder, _Flow, Stop

### Community 87 - "test_harvest_clarification.py"
Cohesion: 0.14
Nodes (22): slots(), test_admin_without_sigma_knowledge_gets_primer_and_picks_an_option(), test_chain_only_behaviour_is_not_forced_into_sigma(), test_clear_request_asks_only_for_the_unnamed_parent(), test_conversation_state_is_private_versioned_and_bound_to_creation(), test_no_telemetry_request_never_reaches_the_model(), test_platform_conflict_is_asked_and_a_linux_shell_is_never_a_windows_rule(), test_real_model_uat() (+14 more)

### Community 88 - "test_uat_new_attack_rules.py"
Cohesion: 0.13
Nodes (18): trace(), analyst_on_ai_rule_incident(), create_rule(), evidence(), incidents_for(), injected(), intent_of(), proc() (+10 more)

### Community 89 - "win_agent_minimal.py"
Cohesion: 0.09
Nodes (15): collect_auth_events(), collect_file_changes(), collect_network(), collect_processes(), _execute_and_ack(), _get_ip_address(), handle_isolate(), handle_remove_registry() (+7 more)

### Community 90 - "ContainmentPanel.jsx"
Cohesion: 0.09
Nodes (19): requestBlock(), decideContainment(), getContainment(), requestContainment(), announce(), IN_FLIGHT(), useAccessControl(), ACTION_COLOR (+11 more)

### Community 91 - "sync_knowledge.py"
Cohesion: 0.12
Nodes (23): _active(), attack_names(), build(), build_attack(), _clean_prose(), fetch_all(), fetch_attack(), fetch_nist() (+15 more)

### Community 92 - "actions"
Cohesion: 0.16
Nodes (31): action_type, category, conflicts_with, depends_on, description, execution, knowledge, operational_risk (+23 more)

### Community 93 - "report_service.py"
Cohesion: 0.10
Nodes (7): Report, ReportRepository, download_report(), generate_report(), list_reports(), ReportService, test_generate_monthly_report()

### Community 94 - "AIAnalysis"
Cohesion: 0.11
Nodes (8): PolicyDeniedError, AIAnalysis, suggest_ai_response(), _run_suggest(), AIResponseService, _fetch_context(), _persist_suggestion(), test_response_prompt_keeps_telemetry_and_history_in_data()

### Community 95 - "test_analysis_cache.py"
Cohesion: 0.15
Nodes (23): fingerprint(), normalize_endpoint(), reset_cache_stats(), add_incident(), Clock, clock(), db(), investigation() (+15 more)

### Community 96 - "network_security.py"
Cohesion: 0.14
Nodes (18): _as_utc(), authenticate_operator_request(), authorize_agent(), _enforce_role_and_scope(), _is_agent_credential(), issue_session(), matches_operator_token(), OperatorContext (+10 more)

### Community 97 - "Event"
Cohesion: 0.14
Nodes (15): Event, EventRepository, clear_events(), create_event(), delete_event(), list_events(), attempt(), classify() (+7 more)

### Community 98 - "test_sigma_web_shell_e2e.py"
Cohesion: 0.12
Nodes (17): ValidationService, dataset_rows(), linux_rule(), no_model(), test_dataset_routes_only_relevant_independent_labels(), test_defective_rules_fail_without_a_dataset(), test_generate_save_validate_activate_detect(), model() (+9 more)

### Community 99 - "create_default_registry"
Cohesion: 0.09
Nodes (6): C2CommunicationRule, create_default_registry(), RiskRuleRegistry, test_port_score_is_weak_and_correlation_counts_the_socket_once(), test_c2_communication_rule(), test_registry_operations()

### Community 100 - "test_containment.py"
Cohesion: 0.17
Nodes (21): attack_processes(), host_risk(), test_chain_processes_do_not_open_a_host_risk_spike(), test_spawns_no_chain_explains_still_open_an_incident(), titles(), act(), chain_incident(), env() (+13 more)

### Community 101 - "levels"
Cohesion: 0.07
Nodes (29): applies_to, classifications, evidence_from, technique_id, category, predicate, text, forbidden_techniques (+21 more)

### Community 102 - "vps_up.sh"
Cohesion: 0.15
Nodes (28): detect_init(), die(), download(), fail(), find_system_python(), glibc_ok(), have(), install_portable_python() (+20 more)

### Community 103 - "sys"
Cohesion: 0.09
Nodes (10): AuthMonitor, syslog_timestamp(), test_auth_monitor_deduplicates_mirrors_and_ignores_non_auth_records(), test_auth_monitor_web_and_ssh_events(), test_send_ws_json_and_wait_receives_response(), test_send_ws_json_no_wait_does_not_block_for_recv(), test_docker_compose_has_restart_unless_stopped(), test_exponential_backoff_progression() (+2 more)

### Community 104 - "agent_ws.py"
Cohesion: 0.12
Nodes (11): ensure_ai_run_schema(), ensure_vuln_intel_schema(), lifespan(), record_sample(), _correlate_web_chain(), _evaluate_incident_rules(), _handle_process_event(), _handle_process_list() (+3 more)

### Community 105 - "ProcessTree.jsx"
Cohesion: 0.15
Nodes (18): ActionsTable(), AutoRollbackTimer(), PolicyTable(), KillProcessModal(), COLOR, TreeNode, TreeNodeInner(), EmptyState() (+10 more)

### Community 106 - "IncidentSeverity"
Cohesion: 0.20
Nodes (17): IncidentSeverity, test_orphaned_payload_without_proc_connector_and_prior_upload_correlates_to_critical(), test_chain_escalation_queues_a_new_analysis(), bypass(), chain_incidents(), condition(), iso(), send() (+9 more)

### Community 107 - "Any"
Cohesion: 0.11
Nodes (13): _as_source(), cached_search(), KnowledgeCache, _process_token(), _token(), FakeKB, test_cached_search_uses_shared_cache(), test_l3_hits_normalized_query() (+5 more)

### Community 108 - "levels"
Cohesion: 0.07
Nodes (28): applies_to, rule_ids, evidence_from, technique_id, category, predicate, text, forbidden_techniques (+20 more)

### Community 109 - "actions"
Cohesion: 0.16
Nodes (28): action_type, category, conflicts_with, depends_on, description, execution, knowledge, operational_risk (+20 more)

### Community 110 - "actions"
Cohesion: 0.16
Nodes (28): action_type, category, conflicts_with, depends_on, description, execution, knowledge, operational_risk (+20 more)

### Community 111 - "WhitelistService"
Cohesion: 0.14
Nodes (9): WhitelistEntry, add_whitelist_entry(), list_whitelist_entries(), remove_whitelist_entry(), WhitelistEntryCreate, WhitelistService, test_add_entry(), test_is_whitelisted_true() (+1 more)

### Community 112 - "test_network_module.py"
Cohesion: 0.12
Nodes (15): test_collection_round_trip(), header(), heartbeat(), snapshot(), test_invalid_operation_is_rejected_before_dispatch(), test_offline_stale_and_platform(), test_old_firewall_commands_are_never_replayed(), test_ssh_probe_requires_enrolled_live_agent_and_checks_recovery() (+7 more)

### Community 113 - "levels"
Cohesion: 0.07
Nodes (27): applies_to, classifications, evidence_from, technique_id, category, predicate, text, forbidden_techniques (+19 more)

### Community 114 - "levels"
Cohesion: 0.07
Nodes (27): applies_to, classifications, evidence_from, technique_id, category, predicate, text, forbidden_techniques (+19 more)

### Community 115 - "levels"
Cohesion: 0.07
Nodes (27): applies_to, host_evidence, evidence_from, technique_id, category, predicate, text, forbidden_techniques (+19 more)

### Community 116 - "Outbox"
Cohesion: 0.16
Nodes (8): Outbox, Clock, DeadSocket, LiveSocket, test_failed_send_keeps_the_batch_ahead_of_newer_items(), test_items_sent_just_before_a_disconnect_are_resent_in_order(), test_old_confirmed_items_are_not_resent_and_memory_is_bounded(), test_web_logs_survive_a_dead_socket_and_are_flushed_on_the_next_connection()

### Community 117 - "run_turn"
Cohesion: 0.14
Nodes (13): upgrade(), RuleConversation, explanation(), finish(), _logsource(), _NoTrace, owned_conversation(), precheck() (+5 more)

### Community 118 - "ConnectionTracker"
Cohesion: 0.11
Nodes (7): ConnectionTracker, test_socket_telemetry_uses_the_observed_file_descriptor(), test_tracker_distinguishes_persistence_and_pid_reuse(), test_12_timestamp_consistency_and_first_seen(), test_1_same_persistent_socket_no_beaconing(), test_7_pid_reuse_recycled_pid(), test_8_listen_socket_and_wildcard_filtered()

### Community 119 - "ProcEventListener"
Cohesion: 0.16
Nodes (10): parse_datagram(), ProcEventListener, subscribe_message(), datagram(), test_buffer_is_bounded(), test_decodes_fork_exec_exit_and_subscription(), test_exec_snapshot_includes_parent_and_skips_agent_children(), test_live_subscription_sees_a_short_lived_shell() (+2 more)

### Community 120 - "levels"
Cohesion: 0.08
Nodes (25): applies_to, classifications, category, predicate, text, forbidden_techniques, attack_ids, categories (+17 more)

### Community 121 - "RiskAssessmentService"
Cohesion: 0.15
Nodes (10): evaluate_agent_risk(), RiskAssessmentDTO, compute_ema(), RiskAssessmentService, test_compute_ema_critical_bypass(), test_evaluate_low_risk(), test_process_risk_brute_force_bypasses_ema(), test_process_risk_critical_attack_bypasses_ema() (+2 more)

### Community 122 - "RiskRule"
Cohesion: 0.20
Nodes (3): RiskRule, MLAnomalyRule, YaraMatchRule

### Community 123 - "inventory.py"
Cohesion: 0.14
Nodes (16): InventoryPackage, schedule_after_inventory(), job(), digest(), ecosystem_for(), InventoryError, recorrelate_from_cache(), schedule_recorrelation() (+8 more)

### Community 124 - "test_risk_rules.py"
Cohesion: 0.16
Nodes (15): CredentialDumpingRule, FileChangesRule, RegistryRule, SuspiciousProcessRule, test_credential_dumping_rule(), test_credential_dumping_rule_normal_lsass_no_fp(), test_credential_dumping_rule_procdump(), test_file_changes_rule() (+7 more)

### Community 125 - "httpx"
Cohesion: 0.11
Nodes (10): IncidentNote, setup_test_db(), test_bulk_resolve_and_delete_incidents(), test_clear_and_delete_events(), async_client(), clean_database(), db_session(), setup_test_database() (+2 more)

### Community 126 - "risk.js"
Cohesion: 0.15
Nodes (15): evaluateRisk(), getAgentRiskScores(), getRiskHistory(), verifyPhase2(), FactorBreakdown(), RiskScoreChart(), useRiskAssessment(), CheckItem() (+7 more)

### Community 127 - "sigma_runtime.py"
Cohesion: 0.15
Nodes (13): candidates(), check_support(), is_reverse_shell_rule(), logsource_category(), match_field(), match_selection(), matching_events(), normalize_event() (+5 more)

### Community 128 - "test_web_compromise_telemetry.py"
Cohesion: 0.16
Nodes (14): entries(), last(), load_agent_module(), login(), test_agent_forwards_app_fields_and_reads_the_right_journal_unit(), test_agent_forwards_application_auth_evidence(), test_every_event_has_identity_process_and_session_link(), test_journal_copy_of_a_request_is_not_forwarded_and_text_lines_have_a_stable_id() (+6 more)

### Community 129 - "response_plan.py"
Cohesion: 0.17
Nodes (15): http_behavior(), build(), conflicting_types(), _evidence_rows(), is_historical(), _kb(), _knowledge_refs(), _knowledge_view() (+7 more)

### Community 130 - "build_alert_context"
Cohesion: 0.24
Nodes (16): build_alert_context(), _fds(), _inode(), load_alert_context(), _mapping(), _network_key(), _project_chain(), _records() (+8 more)

### Community 131 - "test_reasoning_orchestrator.py"
Cohesion: 0.27
Nodes (13): answer(), ask(), stage_status(), stub_analyst(), test_a_score_the_engine_did_not_compute_is_rejected_then_revised(), test_analyst_cannot_change_the_score_or_trigger_a_response(), test_model_timeout_ends_the_run_as_timeout_not_completed(), test_ollama_timeout_is_not_reported_as_completion() (+5 more)

### Community 132 - "web_log_monitor.py"
Cohesion: 0.19
Nodes (7): app_fields(), flush_web_outbox(), send_web_log(), tail_cloudflared_logs(), _tail_fallback_files(), web_log_monitor_task(), WebLogMonitor

### Community 134 - "AppException"
Cohesion: 0.13
Nodes (5): AppException, BandwidthExceededError, CommandExecutionError, LockAcquisitionError, PathNotFoundError

### Community 135 - "auth_router.py"
Cohesion: 0.34
Nodes (12): _clear_refresh_cookie(), _client_ip(), _enforce_csrf(), _is_secure_request(), login(), LoginRequest, logout(), logout_all() (+4 more)

### Community 136 - "dns_tunneling_rule.py"
Cohesion: 0.19
Nodes (5): DnsAnalyzerService, DnsTunnelingRule, test_dns_analyzer_single_query(), test_dns_tunneling_rule(), test_shannon_entropy_calculation()

### Community 137 - "FileIntegrityMonitor"
Cohesion: 0.17
Nodes (4): send_fim_alerts(), FileIntegrityMonitor, test_fim_detects_modification_and_suppresses_repeat(), test_fim_monitor_detects_changes_and_single_alert()

### Community 138 - "KnowledgeBase"
Cohesion: 0.22
Nodes (6): KnowledgeBase, _copy_kb(), kb(), test_invalid_chunk_with_matching_hash_is_never_partial(), test_missing_files_serve_empty_kb(), test_tampered_chunks_serve_empty_kb()

### Community 139 - "ProcessChainRule"
Cohesion: 0.18
Nodes (4): ProcessChainRule, test_process_chain_rule_fallback(), test_python3_spawns_sh_web_rce(), test_process_chain_rule()

### Community 140 - "dns_sniffer.py"
Cohesion: 0.15
Nodes (3): DnsSniffer, _sniff_loop(), parse_dns_question()

### Community 141 - "find_similar"
Cohesion: 0.23
Nodes (8): IncidentPatternCase, find_similar(), PatternFingerprint, record_case(), update_label(), _upsert_case(), _utcnow(), record_guidance()

### Community 143 - ".evaluate"
Cohesion: 0.14
Nodes (4): apply_category_cap(), apply_debounce(), test_risk_assessment_filters_agent_processes(), test_risk_assessment_preserves_score_math_and_writes_snapshot()

### Community 144 - "clean_markup"
Cohesion: 0.19
Nodes (13): _analytic_text(), build_owasp(), build_runbooks(), clean_markup(), _external_id(), _fenced_segments(), make_chunks(), _mapping_text() (+5 more)

### Community 145 - "actions.js"
Cohesion: 0.27
Nodes (10): createAction(), getActionAudit, getActionsByAgent, getAgentActions(), getIncidentActions(), listAllActions(), undoAction(), undoAgentActions() (+2 more)

### Community 146 - "IncidentTimelineService"
Cohesion: 0.16
Nodes (5): get_incident_timeline(), is_eligible_culprit(), IncidentTimelineService, test_9_threads_vs_child_processes(), test_timeline_service_no_hallucinations()

### Community 147 - "test_ai_soc_studio.py"
Cohesion: 0.23
Nodes (8): add_rule(), no_model(), test_editing_active_rule_returns_it_to_pending_and_out_of_the_engine(), test_harvest_saves_rule_visible_in_table_and_kpis(), test_invalid_yaml_is_rejected(), test_rule_matching_no_positive_sample_is_inconclusive_not_validated(), test_rule_the_engine_cannot_run_is_rejected_with_reason(), test_validated_rule_activates_and_detects_synthetic_telemetry()

### Community 148 - "detect_network_shell"
Cohesion: 0.22
Nodes (8): RoutingDecision, _address(), _classify_holder(), detect_network_shell(), _identity(), _process_snapshot(), _related(), test_baselines_and_unverified_connections_do_not_match()

### Community 149 - "KnowledgeChunk"
Cohesion: 0.19
Nodes (5): KnowledgeChunk, _clamp_limit(), _parse_chunk(), test_get_returns_chunk(), serialize()

### Community 152 - "manager"
Cohesion: 0.17
Nodes (12): condition, db, ollama, build, depends_on, environment, networks, ports (+4 more)

### Community 153 - "test_auth_burst_delivery.py"
Cohesion: 0.35
Nodes (7): brute_force_incidents(), hydra_run(), iso(), send_auth(), test_a_later_hydra_run_is_a_new_incident_even_if_the_old_one_was_touched(), test_hydra_burst_is_detected_without_per_request_chain_correlation(), test_resent_batch_after_reconnect_is_not_double_counted()

### Community 154 - "test_firewall_owned_state.py"
Cohesion: 0.27
Nodes (6): scope(), test_lab_vps_ruleset_with_tailscale_and_larp_blocklist_passes(), test_tailscale_changes_are_not_counted_as_drift(), test_tailscale_jump_before_ufw_does_not_break_the_ordering_check(), test_unknown_or_unsafe_state_is_still_refused(), with_entries()

### Community 155 - "frontend"
Cohesion: 0.18
Nodes (11): context, dockerfile, manager, build, depends_on, networks, ports, restart (+3 more)

### Community 156 - "settings.js"
Cohesion: 0.40
Nodes (8): getFileChangesThresholds(), getRiskThresholds(), getSettings(), updateFileChangesThresholds(), updateRiskThresholds(), updateSetting(), DEFAULT_SETTINGS, useSettings()

### Community 158 - "WebAttackRule"
Cohesion: 0.33
Nodes (6): WebAttackRule, test_access_post_counts_do_not_prove_auth_failure(), test_observed_sql_indicator_classifies_probing_without_success(), test_path_traversal_remains_a_separate_request_detection(), test_user_agent_hint_has_no_exploit_or_brute_force_mapping(), test_web_log_monitor_preserves_timestamp_and_drops_credentials()

### Community 159 - "collect_process_info"
Cohesion: 0.22
Nodes (5): collect_process_info(), collect_shadow_copy_indicators(), collect_suspicious_commands(), is_kernel_thread(), is_process_suspicious()

### Community 160 - "get_process_list"
Cohesion: 0.20
Nodes (6): get_file_changes_count(), get_process_list(), _is_priority_process(), test_get_file_changes_count(), test_get_network_connections(), test_get_process_list()

### Community 162 - "db"
Cohesion: 0.20
Nodes (10): environment, image, networks, ports, restart, volumes, POSTGRES_DB, POSTGRES_PASSWORD (+2 more)

### Community 165 - "test_mutating_api_authorization.py"
Cohesion: 0.24
Nodes (4): call(), test_actor_is_the_authenticated_identity_not_the_body(), test_containment_and_configuration_require_admin(), test_incident_workflow_allows_any_configured_operator()

### Community 166 - "test_response_proposal_routing.py"
Cohesion: 0.29
Nodes (5): _counts(), test_historical_incident_remains_readable_and_host_score_does_not_erase_http_evidence(), test_legacy_quick_isolate_on_http_incident_is_policy_denied(), test_legacy_suggest_for_http_incident_is_rejected_synchronously(), test_legacy_suggest_without_triage_reports_insufficient_evidence()

### Community 167 - "benchmark_ai_triage.py"
Cohesion: 0.36
Nodes (5): counts(), main(), pct(), summary(), timed()

### Community 168 - "build_nist"
Cohesion: 0.20
Nodes (7): build_nist(), _join_column(), _nist_category(), _nist_lines(), _prose(), _section(), _table_rows()

### Community 169 - "policies.js"
Cohesion: 0.50
Nodes (6): createPolicy(), deletePolicy(), evaluatePolicy(), listPolicies(), updatePolicy(), usePolicies()

### Community 170 - "AnalysisSummary.jsx"
Cohesion: 0.25
Nodes (8): AnalysisSummary(), box, heading, mono, muted, Refs(), RESULT_LABELS, SEVERITY

### Community 171 - "services"
Cohesion: 0.25
Nodes (7): driver, networks, larp-net, services, volumes, ollama_data, pgdata

### Community 172 - "healthcheck"
Cohesion: 0.46
Nodes (8): healthcheck, interval, retries, start_period, test, timeout, healthcheck, healthcheck

### Community 174 - "ollama"
Cohesion: 0.29
Nodes (7): environment, image, networks, ports, restart, volumes, ollama

### Community 176 - "test/conftest.py"
Cohesion: 0.48
Nodes (5): mock_command_dispatcher(), mock_db(), mock_notification_repo(), mock_notification_service(), mock_repo()

### Community 177 - "cloudflared"
Cohesion: 0.33
Nodes (6): depends_on, environment, image, networks, restart, cloudflared

### Community 178 - "ActionPlan.jsx"
Cohesion: 0.53
Nodes (5): ActionPlan(), CATEGORIES, label(), PlanCard(), RISK

### Community 181 - "network_connection_rule.py"
Cohesion: 0.47
Nodes (3): connection_key(), NetworkConnectionRule, test_network_connection_rule()

### Community 185 - "CpuSpikeRule"
Cohesion: 0.60
Nodes (3): CpuSpikeRule, test_cpu_spike_rule(), test_cpu_spike_rule_skips_kernel_idle()

### Community 188 - "f7a8b9c0d1e2_add_vuln_intel.py"
Cohesion: 0.83
Nodes (3): downgrade(), _tables(), upgrade()

## Knowledge Gaps
- **26 isolated node(s):** `error_message`, `status`, `dst_ip`, `dst_port`, `pid` (+21 more)
  These have ≤1 connection - possible missing edges. (Counts symbols only; 2150 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **73 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `Incident` connect `Incident` to `build_alert_context`, `ResponseAction`, `test_reasoning_orchestrator.py`, `Command`, `risk_analyst.py`, `typing`, `find_similar`, `Base`, `access_control.py`, `IncidentTimelineService`, `web_compromise.py`, `test_ai_soc_studio.py`, `test_auth_burst_delivery.py`, `test_vuln_intel.py`, `ai_triage_service.py`, `rule_assistant.py`, `RuleEngine`, `test_mutating_api_authorization.py`, `test_response_proposal_routing.py`, `ai/decision_trace.py`, `pattern_engine.py`, `response_assist_router.py`, `threat_memory_router.py`, `incident_service.py`, `IncidentService`, `post`, `.put`, `response/containment.py`, `software.py`, `test_ai_agent_pipeline.py`, `app/main.py`, `network_service.py`, `AITriageService`, `test_http_response_assist.py`, `WebAccessLog`, `test_network_shell_evidence.py`, `test_response_plan.py`, `analysis_cache.py`, `test_jwt_auth_and_sessions.py`, `test_network_attribution_and_beaconing.py`, `RiskScoreRecord`, `logging`, `test_threat_memory.py`, `test_uat_new_attack_rules.py`, `report_service.py`, `AIAnalysis`, `test_analysis_cache.py`, `test_sigma_web_shell_e2e.py`, `test_containment.py`, `agent_ws.py`, `IncidentSeverity`, `test_network_module.py`, `RiskAssessmentService`, `httpx`?**
  _High betweenness centrality (0.058) - this node is a cross-community bridge._
- **Are the 120 inferred relationships involving `Incident` (e.g. with `IncidentSeverity` and `IncidentStatus`) actually correct?**
  _`Incident` has 120 INFERRED edges - model-reasoned connections that need verification._
- **What connects `error_message`, `status`, `dst_ip` to the rest of the system?**
  _26 weakly-connected nodes found - possible missing edges._
- **Should `react` be split into smaller, more focused modules?**
  _Cohesion score 0.05985552115583075 - nodes in this community are weakly interconnected._
- **Why does `Base` connect `Base` to `test_web_compromise_telemetry.py`, `test_vuln_assessment.py`, `ResponseAction`, `Command`, `typing`, `PolicyEngineService`, `find_similar`, `Agent`, `AgentGroupService`, `.evaluate`, `access_control.py`, `Incident`, `web_compromise.py`, `threat_memory.py`, `ThreatIntelligenceService`, `get`, `test_vuln_intel.py`, `RuleEngine`, `ProcessInfo`, `SystemSetting`, `monitor.py`, `rule_router.py`, `benchmark_ai_triage.py`, `ai/decision_trace.py`, `database.py`, `asyncio`, `rules.py`, `assessment.py`, `DetectionRule`, `threat_memory_router.py`, `incident_service.py`, `NotificationService`, `.put`, `response/containment.py`, `software.py`, `test_ai_agent_pipeline.py`, `app/main.py`, `f7a8b9c0d1e2_add_vuln_intel.py`, `network_service.py`, `YaraService`, `AITriageService`, `test_http_response_assist.py`, `ProcessChainRuleService`, `WebAccessLog`, `test_triage_knowledge_cache.py`, `Flow`, `ProcessGroupService`, `test_network_shell_evidence.py`, `auth_service.py`, `test_jwt_auth_and_sessions.py`, `RiskScoreRecord`, `test_threat_memory.py`, `report_service.py`, `AIAnalysis`, `test_analysis_cache.py`, `Event`, `agent_ws.py`, `WhitelistService`, `test_network_module.py`, `run_turn`, `inventory.py`, `httpx`?**
  _High betweenness centrality (0.030) - this node is a cross-community bridge._
- **Are the 31 inferred relationships involving `Base` (e.g. with `_tables()` and `_tables()`) actually correct?**
  _`Base` has 31 INFERRED edges - model-reasoned connections that need verification._
- **Should `firewall_control.py` be split into smaller, more focused modules?**
  _Cohesion score 0.051871500147362214 - nodes in this community are weakly interconnected._