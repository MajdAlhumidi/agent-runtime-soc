export type OperatorIdentity = {operator_id:string;role:string;bootstrap:boolean;capabilities:string[]};

export const label = (value:string) => value.replaceAll('_',' ').replaceAll('.',' · ');
export const short = (value:string|null|undefined) => value ? value.slice(0,10) : '—';
export const timestamp = (value:number) => new Date(value*1000).toLocaleString('en-GB',{month:'short',day:'numeric',hour:'2-digit',minute:'2-digit',second:'2-digit'});
export const percent = (value:number) => Math.round(value*100)+'%';

export class RequestError extends Error {
  constructor(public status:number, code:string) { super(label(code)); }
}
export async function apiResponse(key:string, path:string, options:RequestInit={}):Promise<Response> {
  const response = await fetch(path,{...options,headers:{Authorization:`Bearer ${key}`,'Content-Type':'application/json',...options.headers},cache:'no-store'});
  if (!response.ok) {
    let code = `REQUEST_FAILED_${response.status}`;
    try { const body = await response.json(); if (typeof body?.error?.code === 'string') code=body.error.code; } catch { /* safe generic error */ }
    throw new RequestError(response.status,code);
  }
  return response;
}
export async function api<T>(key:string, path:string, options:RequestInit={}):Promise<T> {
  return (await apiResponse(key,path,options)).json() as Promise<T>;
}
export const post = <T,>(key:string,path:string,body:unknown) => api<T>(key,path,{method:'POST',body:JSON.stringify(body)});
