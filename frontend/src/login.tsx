import {useState} from 'react';
import type {FormEvent} from 'react';
import {api} from './api';
import type {OperatorIdentity} from './api';
import {Brand, Icon} from './icons';
import {Callout} from './ui';

export function Login({onLogin}: {onLogin:(key:string)=>void}) {
  const [key,setKey]=useState(''),[visible,setVisible]=useState(false),[error,setError]=useState(''),[busy,setBusy]=useState(false);
  async function submit(e:FormEvent) {
    e.preventDefault();if(busy||!key.trim())return;
    setBusy(true);setError('');setVisible(false);
    try {
      const identity = await api<OperatorIdentity>(key.trim(), '/admin/me');
      if (!identity.capabilities.includes('read')) {
        setError('This key is for the session API. Use a dashboard operator key to sign in.');
        setKey('');
        return;
      }
      onLogin(key.trim());setKey('');
    }
    catch(error){setError(error instanceof Error?error.message:'Connection unavailable');}
    finally{setBusy(false);}
  }
  return <main className="login"><section className="login-visual" aria-label="About Agent Runtime SOC"><Brand large/><div className="login-story"><div className="login-kicker"><span className="status-dot on"/> AGENTIC AI SECURITY</div><h1>Runtime control.<br/><span>Evidence by design.</span></h1><p>A dedicated security operations workspace for protected AI agent activity, authorization and independently observed execution.</p>
      <div className="login-topology" aria-label="Agent request, security policy, execution evidence"><div className="topology-track" aria-hidden="true"/><div className="topology-row"><span className="topology-node"><Icon name="agent" size={24}/></span><div><strong>Agent request</strong><small>Authenticated session context</small></div><span className="topology-step">01</span></div><div className="topology-row active-node"><span className="topology-node"><Icon name="shield" size={25}/></span><div><strong>Runtime policy</strong><small>Allow · deny · human approval</small></div><span className="topology-step">02</span></div><div className="topology-row"><span className="topology-node"><Icon name="decisions" size={24}/></span><div><strong>Recorded outcome</strong><small>Traceable journal and investigation</small></div><span className="topology-step">03</span></div></div>
      <div className="login-scope"><Icon name="lock" size={15}/> Local security workspace · protected adapters only</div></div><div className="login-footer"><span>AGENT RUNTIME SOC</span><span>DEFENSIVE CONTROL PLANE</span></div></section>
    <section className="login-access"><div className="login-mobile-brand"><Brand/></div><div className="login-shell"><div className="login-lock"><Icon name="lock" size={25}/></div><p className="eyebrow">OPERATOR WORKSPACE</p><h2>Welcome to the console</h2><p className="login-description">Authenticate with your authorized operator credential to access the security command center.</p><form onSubmit={submit}>
      <label htmlFor="admin-key">Operator key</label><div className="password-field"><input id="admin-key" data-testid="admin-key" type={visible?'text':'password'} autoComplete="off" required value={key} onChange={e=>setKey(e.target.value)} placeholder="Enter your operator key" spellCheck={false}/><button type="button" className="icon-button" aria-label={visible?'Hide operator key':'Show operator key'} onClick={()=>setVisible(v=>!v)}><Icon name={visible?'eyeOff':'eye'} size={19}/></button></div>
      {error&&<p className="login-error error" role="alert"><Icon name="incident" size={16}/>{error}</p>}<button className="primary login-submit" disabled={busy||!key.trim()} type="submit">{busy?'Connecting…':'Open security console'}<Icon name="arrow" size={18}/></button>
    </form><Callout>Credentials are kept in memory for this console session. Use your authorized local operator key; do not share it.</Callout></div><div className="login-access-foot"><Icon name="shield" size={16}/> Role-scoped access · audit-backed actions</div></section>
  </main>;
}
