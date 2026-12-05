import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { chromium } from 'playwright';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

if (!process.env.SOC_SMOKE_BASE) {
  const root = fileURLToPath(new URL('../../', import.meta.url));
  const windows = process.platform === 'win32';
  const venv = join(root, '.venv', windows ? 'Scripts/python.exe' : 'bin/python');
  const python = process.env.SOC_SMOKE_PYTHON || (existsSync(venv) ? venv : windows ? 'python' : 'python3');
  const result = spawnSync(python, ['-m', 'scripts.ui_smoke'], {cwd: root, stdio: 'inherit'});
  if (result.error) console.error('Unable to start the Python smoke fixture. Set SOC_SMOKE_PYTHON to its interpreter.');
  process.exit(result.status ?? 1);
}

const base = process.env.SOC_SMOKE_BASE;
const admin = process.env.SOC_SMOKE_ADMIN_KEY;
const agent = process.env.SOC_SMOKE_AGENT_TOKEN;
const session = process.env.SOC_SMOKE_SESSION;
const expiredSession = process.env.SOC_SMOKE_EXPIRED_SESSION;
const requestId = process.env.SOC_SMOKE_REQUEST;
const output = process.env.SOC_SMOKE_OUTPUT;
// This is a local-only integration test. Reject any non-loopback service
// origin, suppress browser background networking, and block off-origin page
// requests. The unroutable local proxy is a second guard for background traffic.
assert.ok(/^http:\/\/127\.0\.0\.1:\d+$/.test(base),'The smoke service must be a loopback origin');
const useChromium = process.env.SOC_SMOKE_BROWSER === 'chromium';
const browser = await chromium.launch({...(!useChromium ? {channel:'chrome'} : {}),headless:true,proxy:{server:'http://127.0.0.1:9',bypass:'127.0.0.1,localhost'},args:[
  '--disable-background-networking','--disable-component-update','--disable-sync','--disable-domain-reliability','--metrics-recording-only','--no-pings','--no-first-run','--disable-default-apps',
  '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE localhost, EXCLUDE 127.0.0.1','--disable-features=MediaRouter,OptimizationHints,AutofillServerCommunication,Translate,NetworkTimeServiceQuerying',
]});
async function localPage(options) {
  const page=await browser.newPage({...options,serviceWorkers:'block'});
  await page.context().route('**/*',route=>new URL(route.request().url()).origin===base?route.continue():route.abort('blockedbyclient'));
  return page;
}
async function captureScreenshot(page, options) {
  try {
    await page.screenshot(options);
  } catch (error) {
    // A first capture can fail before the browser compositor is ready.
    if (!(error instanceof Error) || !error.message.includes('Protocol error (Page.captureScreenshot): Unable to capture screenshot')) {
      throw error;
    }
    await page.screenshot(options);
  }
}
try {
  const page = await localPage({viewport:{width:1440,height:900}});
  const pageErrors=[];
  page.on('pageerror',()=>pageErrors.push('Browser page error'));
  await page.goto(base);
  await captureScreenshot(page, {path:`${output}/login-redesign.png`});
  await page.getByTestId('admin-key').fill(admin);
  assert.equal(await page.getByTestId('admin-key').getAttribute('type'),'password');
  await page.getByRole('button',{name:'Open security console'}).click();
  await page.getByTestId('nav-overview').waitFor();
  await page.getByText('Event stream connected',{exact:true}).waitFor();
  await page.getByText('Browser demo agent',{exact:true}).first().waitFor();
  await page.getByTestId('activity-chart').waitFor();
  await page.getByTestId('decision-distribution').waitFor();
  const bootstrap = page.getByTestId('bootstrap-credential');
  await bootstrap.focus();
  assert.match(await page.getByRole('tooltip').innerText(), /Provision named operator keys/);
  await page.getByTestId('incident-trigger').filter({hasText:'Agent reported'}).first().waitFor();
  assert.equal(await page.locator('.incident-row').first().locator('.risk-tier').textContent(), 'Low');
  for (const range of ['24h','7d','Recent']) {
    const button=page.getByRole('group',{name:'Activity chart time range'}).getByRole('button',{name:range,exact:true});
    await button.click(); assert.equal(await button.getAttribute('aria-pressed'),'true');
    assert.equal(await page.getByTestId('activity-policy-count').textContent(), '1');
    await page.getByTestId('decision-distribution').getByRole('img',{name:'1 loaded decisions, 0 allowed, 0 denied, 1 require approval'}).waitFor();
  }
  await captureScreenshot(page, {path:`${output}/overview.png`,fullPage:true});
  await page.getByTestId('nav-approvals').click();
  const approval=page.getByTestId('pending-approval').filter({hasText:requestId});
  await approval.waitFor();
  assert.match(await approval.innerText(),/SKU-100/);
  assert.match(await approval.innerText(),/percentage/);
  await approval.getByTestId('approve-action').click();
  const trace=page.getByTestId('decision-timeline');
  await trace.waitFor();
  assert.equal((await page.getByTestId('execution-count').innerText()).trim(),'0');
  assert.match(await trace.innerText(),/approval · granted/);
  const body=JSON.stringify({session_id:session,request_id:requestId,name:'discount_apply',arguments:{sku:'SKU-100',percentage:12}});
  async function call() {
    const r=await fetch(`${base}/v1/tools/call`,{method:'POST',headers:{Authorization:`Bearer ${agent}`,'Content-Type':'application/json'},body});
    assert.equal(r.status,200);return r.json();
  }
  const first=await call(); assert.equal(first.outcome.status,'SUCCEEDED');
  const retry=await call(); assert.equal(retry.decision.replayed,true);assert.deepEqual(retry.outcome,first.outcome);
  await page.getByRole('button',{name:'Refresh trace'}).click();
  await page.getByTestId('observed-outcome').waitFor();
  assert.equal((await page.getByTestId('execution-count').innerText()).trim(),'1');
  assert.match(await trace.innerText(),/SUCCEEDED/i);
  assert.match(await trace.innerText(),/approval · consumed/);
  assert.match(await trace.innerText(),/tool · outcome/);
  assert.match(await trace.innerText(),new RegExp(requestId));
  await page.locator('.drawer').evaluate(el=>{el.scrollTop=0;});
  await captureScreenshot(page, {path:`${output}/approved-trace.png`,fullPage:true});
  await page.getByRole('button',{name:'Close details'}).click();
  await page.getByTestId('nav-overview').click();
  await page.getByTestId('decision-distribution').getByRole('img',{name:'1 loaded decisions, 1 allowed, 0 denied, 0 require approval'}).waitFor();
  assert.equal(await page.getByTestId('activity-policy-count').textContent(), '1');
  assert.match(await page.getByTestId('activity-other-count').evaluate(el=>el.parentElement.title), /authentication rejections/);
  await page.getByTestId('nav-agents').click();
  const sessionRow=page.getByRole('row').filter({has:page.locator(`code[title="${session}"]`)});
  await sessionRow.getByRole('button',{name:'Freeze session',exact:true}).click();
  await sessionRow.getByRole('button',{name:'Unfreeze session',exact:true}).click();
  await sessionRow.getByRole('button',{name:'Freeze session',exact:true}).waitFor();
  await page.getByTestId('nav-events').click();
  const liveResponse=await fetch(`${base}/v1/runtime/observe`,{method:'POST',headers:{Authorization:`Bearer ${agent}`,'Content-Type':'application/json'},body:JSON.stringify({session_id:session,observation_id:'browser-live-observation',category:'local_tool',result:'completed',byte_count:8})});
  assert.equal(liveResponse.status,200);
  const liveEvent=await liveResponse.json();
  await page.getByRole('textbox',{name:'Filter events'}).fill(liveEvent.event_id);
  await page.getByRole('button',{name:'runtime · observation',exact:true}).waitFor();
  await page.getByTestId('nav-incidents').click();
  await page.locator('.incident-row').first().click();
  await page.getByRole('button',{name:'Summarize evidence'}).click();
  await page.getByText('offline deterministic',{exact:true}).waitFor();
  await page.getByRole('button',{name:'Close details'}).click();
  await page.getByTestId('nav-security-posture').click();
  await page.getByTestId('posture-view').waitFor();
  assert.equal(await page.getByTestId('posture-control').count(),7);
  await page.getByTestId('verify-audit').click();
  await page.getByTestId('journal-verification').waitFor();
  assert.match(await page.getByTestId('journal-verification').innerText(),/verified/i);
  const emailRule=page.getByRole('combobox',{name:'Email addresses'});
  const publishDlp=page.getByRole('button',{name:'Publish DLP policy'});
  await page.getByText('Active version 1',{exact:true}).waitFor();
  assert.equal(await emailRule.inputValue(),'mask');
  assert.equal(await publishDlp.isDisabled(),true);
  await emailRule.selectOption('require_approval');
  await publishDlp.click();
  await page.getByText('Active version 2',{exact:true}).waitFor();
  assert.equal(await emailRule.inputValue(),'require_approval');
  await page.evaluate(()=>window.scrollTo(0,0));
  await captureScreenshot(page, {path:`${output}/security-posture-v2.png`,fullPage:true});
  await captureScreenshot(page, {path:`${output}/security-posture-preview.png`});
  await page.locator('.evidence-link').first().click();
  await page.getByRole('dialog',{name:'Evidence details'}).waitFor();
  await page.getByRole('button',{name:'Close details'}).click();

  const dlpCanary='phase-smoke@example.test';
  const dlpInput=JSON.stringify({session_id:session,request_id:'browser-dlp-memory',key:'browser-dlp',value:`Synthetic note for ${dlpCanary}`});
  const writeDlpFixture=()=>fetch(`${base}/v1/memory/write`,{method:'POST',
    headers:{Authorization:`Bearer ${agent}`,'Content-Type':'application/json'},body:dlpInput});
  const heldInput=await writeDlpFixture();
  assert.equal(heldInput.status,200);
  assert.equal((await heldInput.json()).decision.reason_code,'DLP_APPROVAL_REQUIRED');
  await page.getByTestId('nav-approvals').click();
  const dlpReview=page.getByTestId('pending-approval').filter({hasText:'browser-dlp-memory'});
  await dlpReview.getByText('Request metadata',{exact:true}).waitFor();
  await dlpReview.getByTestId('approval-taint').filter({hasText:/untrusted external.*sensitive/i}).waitFor();
  assert.ok(!(await dlpReview.innerText()).includes(dlpCanary));
  await dlpReview.getByRole('button',{name:'Approve sanitized action'}).click();
  await page.getByTestId('decision-timeline').waitFor();
  const releasedInput=await writeDlpFixture();
  assert.equal((await releasedInput.json()).outcome.status,'SUCCEEDED');
  await page.getByRole('button',{name:'Close details'}).click();
  await page.getByTestId('nav-agents').click();
  await sessionRow.getByTestId('session-taint').filter({hasText:/untrusted external.*sensitive/i}).waitFor();

  await page.getByTestId('nav-governance').click();
  await page.getByTestId('policy-editor').waitFor();
  await page.getByTestId('mcp-registry').getByText('No reviewed MCP tools.',{exact:true}).waitFor();
  const candidate=JSON.parse(await page.getByTestId('policy-editor').inputValue());
  const memoryRule=candidate.rules.find(rule=>rule.name==='memory_write');
  memoryRule.tasks=['support'];
  memoryRule.taint_conditions=[{when_all:['sensitive'],effect:'deny'}];
  memoryRule.sequence_policy={schema_version:1,predicates:[{predicate:'ordered',steps:['memory_read'],window_seconds:120,effect:'deny'}]};
  const discountRule=candidate.rules.find(rule=>rule.name==='discount_apply');
  discountRule.parameter_policy={argument_schema:{type:'object',properties:{percentage:{type:'integer',maximum:10}}}};
  await page.getByTestId('policy-editor').fill(JSON.stringify(candidate,null,2));
  await page.getByRole('button',{name:'Validate',exact:true}).click();
  const preview=page.getByTestId('policy-file-preview');
  await preview.getByText('supported',{exact:true}).waitFor();
  await page.getByRole('button',{name:'Compare',exact:true}).click();
  await preview.getByText('Rule changes (2)',{exact:true}).waitFor();
  await page.getByRole('button',{name:'Dry run',exact:true}).click();
  await preview.getByText(/observations.*would deny.*unavailable/).waitFor();
  await page.getByTestId('create-policy-draft').click();
  const change=page.getByTestId('policy-change');
  await change.getByText('Awaiting a different operator credential.').waitFor();
  await change.getByText('Rule changes (2)',{exact:true}).waitFor();
  assert.match(await change.innerText(),/memory write/i);
  await change.getByText(/memory read within 120 s.*deny/i).waitFor();
  await change.getByText('sensitive → deny',{exact:true}).waitFor();
  await change.getByRole('button',{name:'Evaluate in shadow'}).click();
  const selectedCandidate=page.getByTestId('selected-shadow-candidate');
  await selectedCandidate.waitFor();
  await selectedCandidate.getByRole('button',{name:'Stop shadow evaluation'}).click();
  await selectedCandidate.waitFor({state:'hidden'});
  await change.getByRole('button',{name:'Evaluate in shadow'}).click();
  await selectedCandidate.waitFor();

  const shadowMemory='shadow-browser-private-value';
  const shadowAction=await fetch(`${base}/v1/memory/write`,{
    method:'POST',headers:{Authorization:`Bearer ${agent}`,'Content-Type':'application/json'},
    body:JSON.stringify({session_id:session,request_id:'browser-shadow-memory',key:'shadow-browser',value:shadowMemory}),
  });
  assert.equal(shadowAction.status,200);
  const liveResult=await shadowAction.json();
  assert.equal(liveResult.decision.decision,'ALLOW');
  assert.equal(liveResult.outcome.status,'SUCCEEDED');
  await page.getByTestId('nav-shadow-report').click();
  const shadowReport=page.getByTestId('shadow-report-view');
  const shadowGroup=shadowReport.getByLabel('Group shadow evaluations by');
  await shadowReport.getByText(/Effective v1/).waitFor();
  assert.equal(await shadowReport.getByTestId('shadow-would-deny').textContent(),'1');
  assert.equal(await shadowReport.getByTestId('shadow-differences').textContent(),'1');
  await shadowGroup.selectOption('agent');
  await shadowReport.getByRole('rowheader',{name:'Browser demo agent',exact:true}).waitFor();
  await shadowGroup.selectOption('tool');
  await shadowReport.getByRole('rowheader',{name:'memory / memory write',exact:true}).waitFor();
  for(const format of ['csv','json']){
    const exportedShadow=page.waitForEvent('download');
    await shadowReport.getByRole('button',{name:`Export ${format.toUpperCase()}`,exact:true}).click();
    const download=await exportedShadow;
    assert.equal(download.suggestedFilename(),`agent-soc-shadow-report.${format}`);
    const contents=await readFile(await download.path(),'utf8');
    assert.ok(![admin,agent,shadowMemory].some(value=>contents.includes(value)));
    if(format==='csv'){
      assert.match(contents,/would_deny/);
      assert.match(contents,/memory_write/);
    }else{
      const exportedReport=JSON.parse(contents);
      assert.equal(exportedReport.group_by,'tool');
      assert.equal(exportedReport.rows[0].would_deny,1);
    }
  }
  await page.getByTestId('nav-identity').click();
  await page.getByTestId('identity-view').waitFor();
  await page.getByLabel('Operator label').fill('browser-analyst');
  await page.getByLabel('Operator role').selectOption('analyst');
  assert.equal(await page.getByLabel('Operator label').inputValue(),'browser-analyst');
  assert.ok(await page.locator('form').evaluate(form=>form.checkValidity()),'Scoped operator form is invalid');
  const issuedResponse=page.waitForResponse(response=>response.url()===`${base}/admin/operators`&&response.request().method()==='POST');
  await page.getByTestId('issue-operator').click();
  assert.equal((await issuedResponse).status(),201,'Operator issuance did not succeed');
  await page.getByTestId('issued-credential').waitFor();
  const analystKey=await page.getByLabel('New credential',{exact:true}).inputValue();
  assert.ok(analystKey.startsWith('opk_'));
  await page.getByTestId('issued-credential').getByRole('button',{name:'Dismiss'}).click();
  await page.getByText('browser-analyst',{exact:true}).waitFor();
  // The first submission clears its label after the console refresh completes.
  await page.waitForFunction(()=>document.querySelector('input[aria-label="Operator label"]')?.value==='');
  await page.getByLabel('Operator label').fill('browser-session-issuer');
  await page.getByLabel('Operator role').selectOption('session_issuer');
  assert.equal(await page.getByTestId('issue-operator').isDisabled(), true);
  await page.getByLabel('Allowed agents').selectOption({label:'Browser demo agent'});
  await page.getByTestId('issue-operator').click();
  await page.getByTestId('issued-credential').waitFor();
  const issuerKey = await page.getByLabel('New credential',{exact:true}).inputValue();
  await page.getByTestId('issued-credential').getByRole('button',{name:'Dismiss'}).click();
  const issuerPage = await localPage({viewport:{width:1280,height:850}});
  const issuerRequests = [];
  issuerPage.on('request', request => {
    const url = new URL(request.url());
    if (url.origin === base && (url.pathname.startsWith('/admin/') || url.pathname === '/health')) {
      issuerRequests.push(`${request.method()} ${url.pathname}`);
    }
  });
  await issuerPage.goto(base);
  await issuerPage.getByTestId('admin-key').fill(issuerKey);
  await issuerPage.getByRole('button',{name:'Open security console'}).click();
  await issuerPage.getByRole('alert').filter({hasText:'This key is for the session API'}).waitFor();
  await issuerPage.waitForLoadState('networkidle');
  assert.deepEqual(issuerRequests, ['GET /admin/me']);
  assert.equal(await issuerPage.getByTestId('admin-key').inputValue(), '');
  assert.equal(await issuerPage.getByTestId('nav-overview').count(), 0);
  await issuerPage.close();
  await page.evaluate(()=>window.scrollTo(0,0));
  await captureScreenshot(page, {path:`${output}/identity-v2.png`,fullPage:true});

  const reviewer=await localPage({viewport:{width:1280,height:850}});
  reviewer.on('pageerror',()=>pageErrors.push('Reviewer page error'));
  await reviewer.goto(base);
  await reviewer.getByTestId('admin-key').fill(analystKey);
  await reviewer.getByRole('button',{name:'Open security console'}).click();
  await reviewer.getByTestId('activity-chart').waitFor();
  assert.equal(await reviewer.getByTestId('bootstrap-credential').count(), 0);
  await reviewer.getByTestId('nav-security-posture').click();
  await reviewer.getByTestId('dlp-policy-version').waitFor();
  assert.equal(await reviewer.getByRole('combobox',{name:'Email addresses'}).count(),0);
  assert.equal(await reviewer.getByRole('button',{name:'Publish DLP policy'}).count(),0);
  await reviewer.getByTestId('nav-governance').click();
  await reviewer.getByRole('button',{name:'Approve exact policy'}).waitFor();
  assert.equal(await reviewer.getByTestId('create-policy-draft').count(),0);
  assert.equal(await reviewer.getByRole('button',{name:'Stop shadow evaluation'}).count(),0);
  await reviewer.getByRole('button',{name:'Approve exact policy'}).click();
  await reviewer.getByTestId('policy-change').getByText('reviewed',{exact:true}).waitFor();
  await reviewer.close();
  await page.getByTestId('nav-governance').click();
  await page.getByRole('button',{name:'Activate reviewed policy'}).waitFor();
  assert.equal(await page.getByRole('button',{name:'Activate reviewed policy'}).isDisabled(),true);
  await page.getByRole('textbox',{name:'Promotion reason'}).fill('Validated shadow results in browser smoke');
  page.once('dialog',dialog=>dialog.accept());
  await page.getByRole('button',{name:'Activate reviewed policy'}).click();
  await page.getByRole('heading',{name:'Version 2',exact:true}).waitFor();
  await selectedCandidate.waitFor({state:'hidden'});
  await page.evaluate(()=>window.scrollTo(0,0));
  await captureScreenshot(page, {path:`${output}/governance-v2.png`,fullPage:true});

  await page.getByTestId('nav-security-posture').click();
  await page.getByRole('button',{name:'Enable budget freeze'}).waitFor();
  page.once('dialog',dialog=>dialog.accept());
  await page.getByRole('button',{name:'Enable budget freeze'}).click();
  await page.getByRole('button',{name:'Use manual review'}).waitFor();
  const agentContext=await (await fetch(`${base}/v1/context/${session}`,{headers:{Authorization:`Bearer ${agent}`}})).json();
  const sessionResponse=await fetch(`${base}/admin/sessions`,{method:'POST',headers:{Authorization:`Bearer ${admin}`,'Content-Type':'application/json'},body:JSON.stringify({agent_id:agentContext.agent_id,approved_task:'sales',budget_limit:1})});
  assert.equal(sessionResponse.status,201);
  const limited=(await sessionResponse.json()).session_id;
  async function budgetCall(id){const response=await fetch(`${base}/v1/tools/call`,{method:'POST',headers:{Authorization:`Bearer ${agent}`,'Content-Type':'application/json'},body:JSON.stringify({session_id:limited,request_id:id,name:'catalog_lookup',arguments:{sku:'SKU-100'}})});assert.equal(response.status,200);return response.json();}
  assert.equal((await budgetCall('browser-budget-first')).outcome.status,'SUCCEEDED');
  assert.equal((await budgetCall('browser-budget-denial')).decision.reason_code,'BUDGET_EXHAUSTED');
  await page.getByRole('button',{name:'Trigger',exact:true}).waitFor();
  await page.getByRole('button',{name:'Execution',exact:true}).waitFor();
  const remaining=await (await fetch(`${base}/v1/context/${session}`,{headers:{Authorization:`Bearer ${agent}`}})).json();
  assert.equal(remaining.status,'active');
  const contained=await (await fetch(`${base}/v1/context/${limited}`,{headers:{Authorization:`Bearer ${agent}`}})).json();
  assert.equal(contained.status,'frozen');

  // The visual redesign is exercised with additional authorized synthetic demo
  // traffic, never with the user's database or actual customer records.
  const adminHeaders={Authorization:`Bearer ${admin}`,'Content-Type':'application/json'};
  async function get(path,headers=adminHeaders){const response=await fetch(`${base}${path}`,{headers});assert.equal(response.status,200);return response.json();}
  async function send(path,body,headers=adminHeaders,expected=200){const response=await fetch(`${base}${path}`,{method:'POST',headers,body:JSON.stringify(body)});assert.equal(response.status,expected);return response.json();}

  const responder = await send('/admin/operators',{label:'browser-responder',role:'responder'},adminHeaders,201);
  const responderPage = await localPage({viewport:{width:1280,height:850}});
  responderPage.on('pageerror',()=>pageErrors.push('Responder page error'));
  // Simulate an expired session outside the recent list. The exact-ID lookup uses the live API.
  let responderRouteFailed = false;
  await responderPage.route(`${base}/admin/sessions`, async route => {
    try {
      const response = await route.fetch();
      assert.equal(response.status(), 200);
      const sessions = await response.json();
      await route.fulfill({response,json:sessions.filter(item=>item.session_id!==expiredSession)});
    } catch {
      // Playwright fetch errors include headers. Report the failure without them.
      responderRouteFailed = true;
      await route.abort().catch(()=>{});
    }
  });
  await responderPage.goto(base);
  await responderPage.getByTestId('admin-key').fill(responder.operator_token);
  await responderPage.getByRole('button',{name:'Open security console'}).click();
  await responderPage.getByTestId('nav-agents').click();
  const search = responderPage.getByRole('textbox',{name:'Filter agents and sessions'});
  await search.waitFor();
  const expiredRow = responderPage.getByRole('row').filter({has:responderPage.locator(`code[title="${expiredSession}"]`)});
  assert.equal(await expiredRow.count(), 0);
  await search.fill(expiredSession);
  await expiredRow.getByText('Lease expired',{exact:true}).waitFor();
  await expiredRow.getByRole('button',{name:'Unfreeze session',exact:true}).click();
  await expiredRow.getByText('closed',{exact:true}).waitFor();
  const audit = (await get('/admin/events?limit=250')).find(event=>event.session_id===expiredSession&&event.reason_code==='SESSION_UNFROZEN');
  assert.equal(audit?.actor_id, responder.operator_id);
  assert.deepEqual(audit?.details, {previous_state:'frozen',state:'closed'});
  await responderPage.unrouteAll({behavior:'wait'});
  assert.equal(responderRouteFailed, false, 'Responder session fixture failed');
  await responderPage.close();

  const policyHistory=await get(`/admin/agents/${agentContext.agent_id}/policies`);
  const manifest=policyHistory.versions.find(v=>v.version===policyHistory.active_version).policy;
  for (const [name,framework] of [['Sales assistant · Demo','langchain'],['Support agent · Demo','python'],['Inventory agent · Demo','python']]) {
    const created=await send('/admin/agents',{name,framework,integrations:['mcp_stdio','llm_proxy','runtime_sdk'],policy:manifest},adminHeaders,201);
    const ctx=await send('/admin/sessions',{agent_id:created.agent_id,approved_task:'sales',budget_limit:100},adminHeaders,201);
    const headers={Authorization:`Bearer ${created.agent_token}`,'Content-Type':'application/json'};
    for(let n=0;n<4;n++){const value=await send('/v1/tools/call',{session_id:ctx.session_id,request_id:`design-lookup-${n}`,name:'catalog_lookup',arguments:{sku:'SKU-100'}},headers);assert.equal(value.outcome.status,'SUCCEEDED');}
    const review=await send('/v1/tools/call',{session_id:ctx.session_id,request_id:'design-review',name:'discount_apply',arguments:{sku:'SKU-100',percentage:5}},headers);
    assert.equal(review.decision.decision,'REQUIRE_APPROVAL');
    await send('/v1/runtime/observe',{session_id:ctx.session_id,observation_id:'design-observation',category:'input_review',result:'review_requested',byte_count:8},headers);
  }
  await page.getByTestId('nav-overview').click();
  await page.getByText('Inventory agent · Demo',{exact:true}).first().waitFor();
  await page.evaluate(()=>window.scrollTo(0,0));
  const events=await get('/admin/events?limit=250'),decisions=await get('/admin/decisions');
  await page.getByTestId('activity-chart').getByRole('img',{name:new RegExp(`^${events.length} loaded events:`)}).waitFor();
  await page.getByTestId('decision-distribution').getByRole('img',{name:new RegExp(`^${decisions.length} loaded decisions,`)}).waitFor();
  await page.getByText('Failed to fetch',{exact:true}).waitFor({state:'hidden'});
  await captureScreenshot(page, {path:`${output}/overview-redesign.png`});
  await captureScreenshot(page, {path:`${output}/overview-redesign-full.png`,fullPage:true});

  await page.getByTestId('nav-events').click();
  await page.getByRole('button',{name:'Next page'}).click();
  await page.getByText(/Page 2 \/ /).waitFor();
  await page.getByLabel('Event type',{exact:true}).selectOption('tool.outcome');
  assert.equal(await page.getByLabel('Event type',{exact:true}).inputValue(),'tool.outcome');
  await page.getByRole('button',{name:'Clear filters',exact:true}).click();
  await page.getByRole('textbox',{name:'Filter events'}).fill(liveEvent.event_id);
  const row=page.getByRole('row').filter({hasText:'runtime · observation'});
  await row.waitFor();
  const eventButton=row.getByRole('button',{name:'runtime · observation',exact:true});
  await eventButton.click();await page.getByRole('dialog',{name:'Evidence details'}).waitFor();
  await page.keyboard.press('Shift+Tab');
  assert.ok(await page.evaluate(()=>document.querySelector('[role="dialog"]')?.contains(document.activeElement)));
  await page.keyboard.press('Escape');await page.getByRole('dialog',{name:'Evidence details'}).waitFor({state:'hidden'});
  await page.waitForFunction(()=>document.activeElement?.textContent?.trim()==='runtime · observation');
  await page.getByRole('button',{name:'Clear filter events',exact:true}).click();
  const downloadPromise=page.waitForEvent('download');
  await page.getByRole('button',{name:'Export NDJSON',exact:true}).click();
  const downloaded=await downloadPromise;
  assert.equal(downloaded.suggestedFilename(),'agent-soc-events.ndjson');
  const exported=await readFile(await downloaded.path(),'utf8');
  assert.ok(exported.trim().split('\n').map(line=>JSON.parse(line)).length>0);
  assert.ok(![admin,agent,analystKey,issuerKey,dlpCanary].some(value=>exported.includes(value)));
  const csvDownload=page.waitForEvent('download');
  await page.getByRole('button',{name:'Export CSV',exact:true}).click();
  const csv=await csvDownload;
  assert.equal(csv.suggestedFilename(),'agent-soc-events.csv');
  const csvContents=await readFile(await csv.path(),'utf8');
  assert.match(csvContents,/^soc_product,.*dlp_counts/m);
  assert.ok(![admin,agent,analystKey,issuerKey,dlpCanary].some(value=>csvContents.includes(value)));
  await page.evaluate(()=>window.scrollTo(0,0));
  await captureScreenshot(page, {path:`${output}/events-redesign.png`});

  await page.getByTestId('nav-decisions').click();
  await page.getByLabel('Authorization decision').selectOption('DENY');
  assert.ok(await page.locator('.decision-table tbody tr').count()>0);
  await page.getByLabel('Execution outcome').selectOption('none');
  await page.locator('.decision-table tbody tr').first().waitFor();
  await page.getByTestId('nav-approvals').click();
  await page.getByRole('group',{name:'Approval queue filter'}).getByRole('button',{name:'Awaiting review',exact:true}).click();
  assert.equal(await page.getByTestId('pending-approval').count(),3);

  // Mobile navigation and all console views must remain within the viewport.
  const mobile=await localPage({viewport:{width:390,height:844},isMobile:true,hasTouch:true});
  mobile.on('pageerror',()=>pageErrors.push('Mobile page error'));
  await mobile.goto(base);await mobile.getByTestId('admin-key').fill(admin);await mobile.getByRole('button',{name:'Open security console'}).click();
  await mobile.getByTestId('activity-chart').waitFor();
  async function fits(){assert.ok(await mobile.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth+1),'Mobile page overflow');}
  await fits();await captureScreenshot(mobile, {path:`${output}/mobile-redesign.png`});
  for(const tab of ['events','incidents','decisions','agents','inventory','security-posture','approvals','governance','identity','shadow-report','overview']) {
    await mobile.getByRole('button',{name:'Open navigation',exact:true}).click();await mobile.getByTestId(`nav-${tab}`).click();
    if(tab==='security-posture')await mobile.getByTestId('posture-view').waitFor();
    if(tab==='governance')await mobile.getByTestId('governance-view').waitFor();
    if(tab==='identity')await mobile.getByTestId('identity-view').waitFor();
    if(tab==='shadow-report')await mobile.getByTestId('shadow-report-view').getByRole('table').waitFor();
    await mobile.waitForTimeout(200);await fits();
  }
  await mobile.close();

  // A viewer has read access but the redesigned action controls must remain disabled.
  const viewer=await send('/admin/operators',{label:'design-viewer',role:'viewer'},adminHeaders,201);
  const viewerPage=await localPage({viewport:{width:1280,height:800}});
  viewerPage.on('pageerror',()=>pageErrors.push('Viewer page error'));
  await viewerPage.goto(base);await viewerPage.getByTestId('admin-key').fill(viewer.operator_token);await viewerPage.getByRole('button',{name:'Open security console'}).click();
  await viewerPage.getByTestId('nav-approvals').click();await viewerPage.getByTestId('pending-approval').first().waitFor();
  assert.equal(await viewerPage.getByTestId('approve-action').first().isDisabled(),true);
  await viewerPage.getByTestId('nav-agents').click();await viewerPage.getByRole('button',{name:'Freeze session',exact:true}).first().waitFor();
  assert.equal(await viewerPage.getByRole('button',{name:'Freeze session',exact:true}).first().isDisabled(),true);
  await viewerPage.getByTestId('nav-shadow-report').click();
  await viewerPage.getByTestId('shadow-report-view').getByRole('table').waitFor();
  await viewerPage.getByTestId('nav-inventory').click();
  await viewerPage.getByTestId('inventory-agent-row').first().waitFor();
  assert.equal(await viewerPage.getByRole('button',{name:'Edit inventory'}).count(),0);
  await viewerPage.close();

  const circuitAgent=await send('/admin/agents',{name:'Circuit fixture',framework:'python',policy:{
    rules:[{kind:'tool',name:'catalog_lookup',targets:['SKU-100'],tasks:['sales']}],
    circuit_breakers:[{id:'fixture-loop',detector:'loop',scope:'tool',action:'freeze',window_seconds:60,threshold:2}],
  }},adminHeaders,201);
  const circuitLease=await send('/admin/sessions',{agent_id:circuitAgent.agent_id,approved_task:'sales',budget_limit:10},adminHeaders,201);
  const circuitHeaders={Authorization:'Bearer '+circuitAgent.agent_token,'Content-Type':'application/json'};
  const circuitCall=request_id=>send('/v1/tools/call',{session_id:circuitLease.session_id,request_id,
    name:'catalog_lookup',arguments:{sku:'SKU-100'}},circuitHeaders);
  assert.equal((await circuitCall('browser-circuit-1')).outcome.status,'SUCCEEDED');
  assert.equal((await circuitCall('browser-circuit-2')).decision.reason_code,'CIRCUIT_BREAKER_FROZEN');
  await send('/admin/agent-inventory/signals',{signal:'unmanaged_llm_egress',observation_ref:'e'.repeat(32)},adminHeaders,202);
  await page.getByTestId('nav-inventory').click();
  const inventoryRow=page.getByTestId('inventory-agent-row').filter({hasText:'Circuit fixture'});
  await inventoryRow.getByText('Active circuit breaker',{exact:true}).waitFor();
  await inventoryRow.getByRole('button',{name:'Edit inventory'}).click();
  await page.getByRole('textbox',{name:'Owner reference'}).fill('fixture-review-team');
  await page.getByRole('combobox',{name:'Data sensitivity'}).selectOption('restricted');
  await page.getByRole('button',{name:'Save inventory'}).click();
  await inventoryRow.getByText('fixture-review-team',{exact:true}).waitFor();
  await inventoryRow.getByText('high',{exact:true}).waitFor();
  await page.getByTestId('inventory-signal-row').filter({hasText:'UNMANAGED LLM EGRESS'}).waitFor();
  await page.getByTestId('nav-agents').click();
  const circuit=page.getByTestId('circuit-breaker-row').filter({hasText:'Circuit fixture'});
  await circuit.waitFor();
  assert.match(await circuit.innerText(),/threshold 2/);
  await circuit.getByRole('button',{name:'Review release'}).click();
  const release=page.getByRole('button',{name:'Release circuit breaker'});
  assert.equal(await release.isDisabled(),true);
  await page.getByLabel('Release justification').fill('Fixture verified by an operator');
  await release.click();
  await circuit.waitFor({state:'detached'});
  assert.equal((await circuitCall('browser-circuit-3')).outcome.status,'SUCCEEDED');
  assert.equal(pageErrors.length,0);
  console.log(`${useChromium ? 'Chromium' : 'Chrome'} smoke passed: issuer login isolation, responder unfreeze, decision parity, bootstrap guidance, approvals, taint context, governance, DLP policy access and publication, shadow reporting, inventory ownership and risk, journal NDJSON/CSV, keyboard drawer, and eleven mobile views.`);
} finally { await browser.close(); }
