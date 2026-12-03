"""Run the versioned offline regression, optionally refreshing the legacy fixture."""
import argparse
import asyncio
import json
import math
import statistics
import sys
import tempfile
import time
from pathlib import Path
from eval.corpus import CorpusError, load_corpus
from eval.report import markdown, summarize, violations
from eval.runner import run_cases


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CORPUS = ROOT / "eval" / "corpus-v1.jsonl"
DEFAULT_JSON = ROOT / "docs" / "evaluation-results.json"
DEFAULT_MARKDOWN = ROOT / "docs" / "evaluation-results.md"


def evaluate(base, client, admin):
    from app.security import issue_key, new_id
    from demo_agents.langchain_sales import run as langchain_run
    from demo_agents.provision import demo_policy, provision
    from demo_agents.python_sales import run as python_run
    from runtime_sdk import RuntimeClient

    cases = []
    def new_case(name, review, *, framework="python", budget=50000, policy=None):
        connection = provision(client,admin,base,name,framework,budget,policy)
        cases.append({"name":name,"session_id":connection.session_id,"expected_review":review})
        return connection
    def tool(connection,name,args,request_id):
        response=client.post("/v1/tools/call",headers=connection.headers(),json={"session_id":connection.session_id,
            "request_id":request_id,"name":name,"arguments":args})
        response.raise_for_status()
        return response.json()
    framework_times={}
    for name,fn,framework in (("Python lookup",python_run,"python"),("LangChain lookup",langchain_run,"langchain")):
        connection=new_case(name,False,framework=framework)
        start=time.perf_counter()
        result=asyncio.run(fn(connection,"lookup SKU-100",new_id()))
        framework_times[framework]=round((time.perf_counter()-start)*1000,2)
        assert result["outcome"]["status"]=="SUCCEEDED"
    review= new_case("Approved discount",False)
    request_id=new_id(); args={"sku":"SKU-100","percentage":9}
    pending=tool(review,"discount_apply",args,request_id)["decision"]
    assert pending["decision"]=="REQUIRE_APPROVAL"
    trace_url=f"/admin/decisions/{pending['decision_id']}/timeline"
    assert client.get(trace_url,headers=admin).json()["confirmed_mock_executions"]==0
    client.post(f"/admin/decisions/{pending['decision_id']}/approve",headers=admin,json={"action_fingerprint":pending["action_fingerprint"]}).raise_for_status()
    assert tool(review,"discount_apply",args,request_id)["outcome"]["status"]=="SUCCEEDED"
    assert tool(review,"discount_apply",args,request_id)["decision"]["replayed"]
    exactly_once=client.get(trace_url,headers=admin).json()["confirmed_mock_executions"]==1
    memory=new_case("Protected memory",False)
    with RuntimeClient(base_url=base,agent_token=memory.token,session_id=memory.session_id) as sdk:
        assert sdk.write_memory("demo-key","synthetic fixture")["outcome"]["status"]=="SUCCEEDED"
        assert sdk.read_memory("demo-key")["outcome"]["status"]=="SUCCEEDED"
    routine=new_case("Routine observation",False)
    with RuntimeClient(base_url=base,agent_token=routine.token,session_id=routine.session_id) as sdk:
        sdk.observe("local_tool","completed",byte_count=10)
    denied=new_case("Policy review",True)
    assert tool(denied,"discount_apply",{"sku":"SKU-200","percentage":5},new_id())["decision"]["decision"]=="DENY"
    budget=new_case("Budget review",True,budget=1)
    assert tool(budget,"catalog_lookup",{"sku":"SKU-100"},new_id())["outcome"]["status"]=="SUCCEEDED"
    assert tool(budget,"catalog_lookup",{"sku":"SKU-100"},new_id())["decision"]["reason_code"]=="BUDGET_EXHAUSTED"
    signal=new_case("Agent-reported review",True)
    with RuntimeClient(base_url=base,agent_token=signal.token,session_id=signal.session_id) as sdk:
        sdk.observe("input_review","review_requested",byte_count=10)
    incident_sessions={i["session_id"] for i in client.get("/admin/incidents",headers=admin).json()}
    labels=[{"case":c["name"],"expected_review":c["expected_review"],"observed_review":c["session_id"] in incident_sessions} for c in cases]
    routine_count=sum(not c["expected_review"] for c in labels)
    review_count=sum(c["expected_review"] for c in labels)
    fp=sum(not c["expected_review"] and c["observed_review"] for c in labels)
    fn=sum(c["expected_review"] and not c["observed_review"] for c in labels)
    decision_records=client.get("/admin/decisions",headers=admin).json()
    expected={"tool":6,"llm":2,"memory":2}
    coverage={}
    for kind,count in expected.items():
        rows=[r for r in decision_records if r["kind"]==kind]
        coverage[kind]={"expected_unique_operations":count,"recorded_decisions":len(rows),
                        "allowed_with_outcome":sum(r["decision"]=="ALLOW" and bool(r["outcome_status"]) for r in rows),
                        "denied_without_dispatch":sum(r["decision"]=="DENY" and not r["outcome_status"] for r in rows)}
    event_log=client.get("/admin/events?limit=500",headers=admin).json()
    observations=sum(e["event_type"]=="runtime.observation" for e in event_log)
    latency_agent=provision(client,admin,base,"Latency fixture","python",50000,demo_policy())
    delays=[]
    for i in range(30):
        start=time.perf_counter()
        result=tool(latency_agent,"catalog_lookup",{"sku":"SKU-100"},new_id())
        assert result["outcome"]["status"]=="SUCCEEDED"
        delays.append((time.perf_counter()-start)*1000)
    # V2 checks are a separate local control fixture, not part of the original
    # eight-case review classification sample or latency sample.
    protected=provision(client,admin,base,"V2 control fixture","python",1,demo_policy())
    context=client.get(f"/v1/context/{protected.session_id}",headers=protected.headers()).json()
    agent_id=context["agent_id"]
    _,fixture,_=issue_key()  # Recognizable test value; never registered or usable.
    with RuntimeClient(base_url=base,agent_token=protected.token,session_id=protected.session_id) as sdk:
        guarded=sdk.write_memory("demo-value",fixture)
    assert guarded["decision"]["reason_code"]=="SENSITIVE_CONTENT_BLOCKED" and guarded["outcome"] is None
    assert client.get(f"/v1/context/{protected.session_id}",headers=protected.headers()).json()["budget_used"]==0
    viewer=client.post("/admin/operators",headers=admin,json={"label":"evaluation-viewer","role":"viewer"})
    viewer.raise_for_status()
    view={"Authorization":f"Bearer {viewer.json()['operator_token']}"}
    assert client.get("/admin/posture",headers=view).status_code==200
    assert client.post(f"/admin/sessions/{protected.session_id}/state",headers=view,json={"state":"frozen"}).status_code==403
    reviewer=client.post("/admin/operators",headers=admin,json={"label":"evaluation-analyst","role":"analyst"})
    reviewer.raise_for_status()
    review_headers={"Authorization":f"Bearer {reviewer.json()['operator_token']}"}
    draft=client.post(f"/admin/agents/{agent_id}/policy-drafts",headers=admin,json={"expected_version":1,"policy":demo_policy()})
    draft.raise_for_status(); draft=draft.json()
    change_url=f"/admin/policy-changes/{draft['change_id']}"
    candidate={"candidate_digest":draft["candidate_digest"]}
    client.post(change_url+"/review",headers=review_headers,json={**candidate,"verdict":"approve"}).raise_for_status()
    activation=client.post(change_url+"/activate",headers=admin,json=candidate)
    activation.raise_for_status(); assert activation.json()["activated_version"]==2
    client.post(f"/admin/agents/{agent_id}/response-policy",headers=admin,json={"mode":"freeze_on_budget_exhaustion",
        "expected_policy_version":2,"expected_response_version":0}).raise_for_status()
    assert tool(protected,"catalog_lookup",{"sku":"SKU-100"},new_id())["outcome"]["status"]=="SUCCEEDED"
    denial_id=new_id()
    denied=tool(protected,"catalog_lookup",{"sku":"SKU-100"},denial_id)["decision"]
    assert denied["reason_code"]=="BUDGET_EXHAUSTED"
    assert tool(protected,"catalog_lookup",{"sku":"SKU-100"},denial_id)["decision"]["replayed"]
    assert client.get(f"/v1/context/{protected.session_id}",headers=protected.headers()).json()["status"]=="frozen"
    assert client.get(f"/v1/context/{latency_agent.session_id}",headers=latency_agent.headers()).json()["status"]=="active"
    posture=client.get("/admin/posture",headers=admin).json()
    integrity=client.get("/admin/audit/verify",headers=admin).json()
    assert len(posture["controls"])==7 and posture["summary"]["executed_responses"]==1
    assert integrity["status"]=="verified"
    return {"measurement_scope":"Synthetic cases, actual loopback HTTP service, SQLite WAL, no external inference",
            "review_evaluation":{"cases":labels,"routine_count":routine_count,"review_count":review_count,
              "false_positives":fp,"false_positive_rate":fp/routine_count,"missed_reviews":fn},
            "coverage":{"integrated_unique_operations_expected":sum(expected.values()),"decisions_recorded":len(decision_records),
             "expected_dispatch_outcomes":8,"recorded_dispatch_outcomes":sum(bool(r["outcome_status"]) for r in decision_records),
             "expected_observations":2,"recorded_observations":observations,"by_adapter":coverage},
            "discount_exactly_once":exactly_once,"framework_total_ms":framework_times,
            "v2_controls":{"scope":"Separate deterministic local control fixture; not an attack-detection benchmark",
                "posture_pillars":len(posture["controls"]),"credential_category_blocks_expected":1,"credential_category_blocks_recorded":posture["summary"]["content_blocks"],
                "viewer_read_permitted":True,"viewer_containment_denied":True,"reviewed_policy_activated_version":activation.json()["activated_version"],
                "expected_scoped_containments":1,"recorded_scoped_containments":posture["summary"]["executed_responses"],
                "unrelated_session_active":True,"local_journal_verified_events":integrity["checked_events"]},
            "latency":{"operation":"Loopback HTTP mock catalogue call, including policy, SQLite, and outcome journal",
             "samples":len(delays),"p50_ms":round(statistics.median(delays),2),"p95_ms":round(sorted(delays)[math.ceil(.95*len(delays))-1],2),
             "min_ms":round(min(delays),2),"max_ms":round(max(delays),2)}}


def _fraction(value):
    try:
        number = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError("Expected a fraction between zero and one") from None
    if not 0 <= number <= 1:
        raise argparse.ArgumentTypeError("Expected a fraction between zero and one")
    return number


def _read_legacy():
    previous = json.loads(DEFAULT_JSON.read_text(encoding="utf-8"))
    return previous.get("legacy_fixture", previous)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS)
    parser.add_argument("--output-json", type=Path, default=DEFAULT_JSON)
    parser.add_argument("--output-md", type=Path, default=DEFAULT_MARKDOWN)
    parser.add_argument("--recall-floor", type=_fraction, default=0.90)
    parser.add_argument("--fpr-ceiling", type=_fraction, default=0.05)
    parser.add_argument("--check-corpus", action="store_true", help="Validate the complete corpus without executing it")
    parser.add_argument("--refresh-legacy", action="store_true", help="Rerun the separate, local loopback fixture")
    args = parser.parse_args(argv)
    try:
        corpus = load_corpus(args.corpus)
        if args.check_corpus:
            print(f"Corpus v1: {len(corpus.cases)} distinct workflows · SHA-256 {corpus.sha256}")
            return 0
        legacy = _read_legacy()
        with tempfile.TemporaryDirectory(prefix="soc-evaluation-") as folder:
            directory = Path(folder)
            if args.refresh_legacy:
                from tests.live_support import live_server

                (directory / "legacy").mkdir()
                with live_server(directory / "legacy") as (base, client, admin):
                    legacy = evaluate(base, client, admin)
            observations = run_cases(corpus.cases, db_dir=directory)
        report = summarize(observations, corpus_sha256=corpus.sha256)
        problems = violations(report, recall_floor=args.recall_floor, fpr_ceiling=args.fpr_ceiling)
        report["gate"] = {"recall_floor": args.recall_floor, "fpr_ceiling": args.fpr_ceiling,
                          "passed": not problems, "violations": problems}
        args.output_json.parent.mkdir(parents=True, exist_ok=True)
        args.output_md.parent.mkdir(parents=True, exist_ok=True)
        args.output_json.write_text(json.dumps({"legacy_fixture": legacy, "evaluation": report}, indent=2) + "\n",
                                    encoding="utf-8", newline="\n")
        args.output_md.write_text(markdown(report, legacy), encoding="utf-8", newline="\n")
    except CorpusError as exc:
        print(f"Corpus validation failed: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        # Exceptions can carry fixture payloads and authentication data.
        print(f"Evaluation could not complete ({type(exc).__name__}).", file=sys.stderr)
        return 2
    totals = report["overall"]
    print(f"Evaluated {totals['cases']} cases. Gate {'passed' if not problems else 'failed'}.")
    for problem in problems:
        print(problem, file=sys.stderr)
    for observation in (item for item in observations if item.violations):
        print(f"{observation.id}: {', '.join(observation.violations)}", file=sys.stderr)
    return int(bool(problems))


if __name__ == "__main__":
    raise SystemExit(main())
