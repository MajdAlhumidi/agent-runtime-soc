"""Reproducible offline demonstration against a running local SOC service."""
import argparse
import asyncio
import os
import time
import httpx
from .provision import provision
from .python_sales import propose
from .langchain_sales import run as langchain_run
from runtime_sdk import RuntimeClient
from app.security import local_url, new_id


async def exercise(base, admin_key, automatic):
    admin = {"Authorization":f"Bearer {admin_key}"}
    with httpx.Client(base_url=local_url(base), trust_env=False, timeout=20) as client:
        python = provision(client, admin, base, "Python sales agent", "python")
        langchain = provision(client, admin, base, "LangChain sales agent", "langchain")
        name, args = await propose(python, "discount SKU-100 10")
        request_id = new_id()
        pending = await python.call(name, args, request_id)
        decision = pending["decision"]
        assert decision["decision"] == "REQUIRE_APPROVAL" and pending["outcome"] is None
        timeline = f"/admin/decisions/{decision['decision_id']}/timeline"
        assert client.get(timeline,headers=admin).json()["confirmed_mock_executions"] == 0
        print(f"Discount pending for request {request_id}. Confirmed executions: 0", flush=True)
        if automatic:
            client.post(f"/admin/decisions/{decision['decision_id']}/approve", headers=admin,
                        json={"action_fingerprint":decision["action_fingerprint"]}).raise_for_status()
        else:
            print(f"Open {base}, select Approvals, and approve the exact synthetic action. Waiting for up to 180 seconds.",flush=True)
            deadline = time.monotonic()+180
            while time.monotonic()<deadline:
                reviews = client.get("/admin/approvals/pending",headers=admin).json()
                if any(p["decision_id"]==decision["decision_id"] and p["active_approval_id"] for p in reviews):
                    break
                await asyncio.sleep(1)
            else:
                raise RuntimeError("The demo approval was not completed in time")
        completed = await python.call(name,args,request_id)
        assert completed["outcome"]["status"] == "SUCCEEDED"
        repeated = await python.call(name,args,request_id)
        assert repeated["decision"]["replayed"] and repeated["outcome"]==completed["outcome"]
        trace = client.get(timeline,headers=admin).json()
        assert trace["confirmed_mock_executions"]==1
        print("Discount approved and executed exactly once; duplicate request reused the recorded outcome.",flush=True)
        second = await langchain_run(langchain,"lookup SKU-200")
        assert second["outcome"]["status"]=="SUCCEEDED"
        print("LangChain catalogue lookup confirmed through the same MCP gateway.",flush=True)
        with RuntimeClient(base_url=base,agent_token=langchain.token,session_id=langchain.session_id) as sdk:
            assert sdk.write_memory("demo-context","synthetic catalogue preference")["outcome"]["status"]=="SUCCEEDED"
            assert sdk.read_memory("demo-context")["outcome"]["status"]=="SUCCEEDED"
            sdk.observe("input_review","review_requested",byte_count=20)
        # A normal out-of-policy catalogue choice is a synthetic review fixture.
        denied = await python.call("discount_apply",{"sku":"SKU-200","percentage":5},new_id())
        assert denied["decision"]["decision"]=="DENY"
        cases = client.get("/admin/incidents",headers=admin).json()
        print(f"Demo complete. Recorded review cases: {len(cases)}. Dashboard: {base}",flush=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url",default="http://127.0.0.1:8765")
    parser.add_argument("--auto-approve-demo",action="store_true",help="Explicitly approve the synthetic discount as the demo operator")
    args=parser.parse_args()
    asyncio.run(exercise(args.base_url,os.environ["SOC_ADMIN_KEY"],args.auto_approve_demo))


if __name__=="__main__":
    main()
