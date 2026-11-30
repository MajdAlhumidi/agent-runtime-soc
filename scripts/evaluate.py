"""Measure local fixture results, with explicit denominators and no real customer data."""
import asyncio
import json
import math
import statistics
import tempfile
import time
from pathlib import Path
from demo_agents.provision import provision, demo_policy
from demo_agents.python_sales import run as python_run
from demo_agents.langchain_sales import run as langchain_run
from runtime_sdk import RuntimeClient
from tests.live_support import live_server
from app.security import new_id


def evaluate(base, client, admin):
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
    return {"measurement_scope":"Synthetic cases, actual loopback HTTP service, SQLite WAL, no external inference",
            "review_evaluation":{"cases":labels,"routine_count":routine_count,"review_count":review_count,
              "false_positives":fp,"false_positive_rate":fp/routine_count,"missed_reviews":fn},
            "coverage":{"integrated_unique_operations_expected":sum(expected.values()),"decisions_recorded":len(decision_records),
             "expected_dispatch_outcomes":8,"recorded_dispatch_outcomes":sum(bool(r["outcome_status"]) for r in decision_records),
             "expected_observations":2,"recorded_observations":observations,"by_adapter":coverage},
            "discount_exactly_once":exactly_once,"framework_total_ms":framework_times,
            "latency":{"operation":"Loopback HTTP mock catalogue call, including policy, SQLite, and outcome journal",
             "samples":len(delays),"p50_ms":round(statistics.median(delays),2),"p95_ms":round(sorted(delays)[math.ceil(.95*len(delays))-1],2),
             "min_ms":round(min(delays),2),"max_ms":round(max(delays),2)}}


def main():
    root=Path(__file__).resolve().parents[1]
    (root/"data").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="soc-evaluation-",dir=root/"data") as tmp:
        with live_server(Path(tmp)) as (base,client,admin):
            report=evaluate(base,client,admin)
    output=root/"docs"/"evaluation-results.json"
    output.parent.mkdir(exist_ok=True)
    output.write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8")
    print(json.dumps(report,indent=2))


if __name__=="__main__":
    main()
