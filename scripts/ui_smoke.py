"""Run the built dashboard in a temporary Chrome session with synthetic records."""
import os
import subprocess
import tempfile
from pathlib import Path
from demo_agents.provision import provision
from tests.live_support import live_server
from app.security import new_id


def main():
    root=Path(__file__).resolve().parents[1]
    artifacts=root/"data"/"verification"
    artifacts.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="ui-smoke-",dir=root/"data") as tmp:
        with live_server(Path(tmp)) as (base,client,admin):
            a=provision(client,admin,base,"Browser demo agent","python")
            request_id=new_id()
            r=client.post("/v1/tools/call",headers=a.headers(),json={"session_id":a.session_id,"request_id":request_id,
                           "name":"discount_apply","arguments":{"sku":"SKU-100","percentage":12}})
            assert r.status_code==200 and r.json()["decision"]["decision"]=="REQUIRE_APPROVAL"
            client.post("/v1/runtime/observe",headers=a.headers(),json={"session_id":a.session_id,"observation_id":new_id(),
                        "category":"input_review","result":"review_requested","byte_count":10}).raise_for_status()
            env=dict(os.environ,SOC_SMOKE_BASE=base,SOC_SMOKE_ADMIN_KEY=admin["Authorization"].split(" ",1)[1],
                     SOC_SMOKE_AGENT_TOKEN=a.token,SOC_SMOKE_SESSION=a.session_id,SOC_SMOKE_REQUEST=request_id,SOC_SMOKE_OUTPUT=str(artifacts),
                     POWERSHELL_TELEMETRY_OPTOUT="1",DOTNET_CLI_TELEMETRY_OPTOUT="1",DO_NOT_TRACK="1",
                     NODE_USE_ENV_PROXY="0",PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD="1",OTEL_SDK_DISABLED="true",
                     HTTP_PROXY="http://127.0.0.1:9",HTTPS_PROXY="http://127.0.0.1:9",ALL_PROXY="http://127.0.0.1:9",
                     NO_PROXY="127.0.0.1,localhost",http_proxy="http://127.0.0.1:9",https_proxy="http://127.0.0.1:9",
                     all_proxy="http://127.0.0.1:9",no_proxy="127.0.0.1,localhost")
            subprocess.run(["node",str(root/"frontend"/"scripts"/"ui-smoke.mjs")],cwd=root,env=env,check=True,timeout=240)


if __name__=="__main__":
    main()
