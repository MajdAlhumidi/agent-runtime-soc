import {useCallback,useState} from 'react';
import {createRoot} from 'react-dom/client';
import {Console} from './console';
import {Login} from './login';
import './styles.css';

function App(){
  // The operator key remains in this React session, not browser persistence.
  const [key,setKey]=useState<string|null>(null);
  const logout=useCallback(()=>setKey(null),[]);
  return key?<Console adminKey={key} logout={logout}/>:<Login onLogin={setKey}/>;
}

createRoot(document.getElementById('root')!).render(<App/>);
