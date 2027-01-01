(() => {
  'use strict';
  function mount() {
    const top=document.querySelector('.soc-topbar');
    if (!top || document.getElementById('hhSignOut')) return;
    const link=document.createElement('a');
    link.id='hhSignOut';
    link.href='/logout';
    link.textContent='Sign out';
    link.style.cssText='color:#ffcb74;font-size:1.125rem;font-weight:600;padding:.6rem';
    top.append(link);
  }
  let checking=false;
  async function verify(){
    if(checking || document.hidden)return;
    checking=true;
    const abort=new AbortController();
    const timer=setTimeout(()=>abort.abort(),8000);
    try{
      const response=await fetch('/api/admin-session',{cache:'no-store',signal:abort.signal});
      if(response.status===401)location.replace('/login');
    }catch(_){ /* The existing dashboard handles connectivity failures. */ }
    finally{clearTimeout(timer);checking=false;}
  }
  window.addEventListener('pageshow',()=>{
    mount();
    if (!document.getElementById('hhSignOut')) {
      const observer=new MutationObserver(()=>{
        mount();
        if(document.getElementById('hhSignOut'))observer.disconnect();
      });
      observer.observe(document.body,{subtree:true,childList:true});
    }
    verify();
  });
  document.addEventListener('visibilitychange',verify);
  setInterval(verify,60000);
})();
