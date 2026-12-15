'use strict';
let csrf = '', busy = false, qrDevice = null;
const el = id => document.getElementById(id);
const names = {'home-windows':'Windows','travel-macos':'Mac','home-openclash':'软路由','phone-android':'Android 手机','phone-ios':'iPhone'};
const platforms = {windows:['电脑','Windows'],macos:['电脑','Mac'],openclash:['路由','OpenClash 软路由'],android:['手机','Android'],ios:['手机','iPhone / iPad']};
const clientCatalog = {
 cmfa:{name:'Clash Meta for Android',download:'https://github.com/MetaCubeX/ClashMetaForAndroid/releases/latest',guide:'在“配置”中点“＋”，选择“从 URL 导入”，粘贴下方复制的安卓订阅地址并保存，再选中此配置；在配置编辑页设置自动更新。'},
 party:{name:'Clash Party',download:'https://github.com/mihomo-party-org/clash-party/releases/latest',guide:'使用 Mihomo 内核，在订阅管理中添加远程订阅并粘贴地址，导入后启用。保留订阅自带规则与策略组，避免额外覆写改变分流；设置自动更新。'},
 verge:{name:'Clash Verge Rev',download:'https://github.com/clash-verge-rev/clash-verge-rev/releases/latest',guide:'在“订阅”页面粘贴下方复制的地址，导入远程订阅，并开启自动更新。'},
 flclash:{name:'FlClash',download:'https://github.com/concord-net/FlClash/releases/latest',guide:'在“配置”中添加链接，粘贴订阅地址，导入后选中该配置并设置自动更新。'},
 clashmi:{name:'Clash Mi',download:'https://github.com/KaringX/clashmi/releases/latest',guide:'添加远程配置，粘贴订阅地址，保存后选择该配置；在客户端开启订阅自动更新。'},
 clashmi_ios:{name:'Clash Mi',download:'https://apps.apple.com/us/app/clash-mi/id6744321968',guide:'从 App Store 安装后，添加远程配置并粘贴订阅地址。商店可用性取决于账号地区；在客户端设置自动更新。'},
 openclash:{name:'OpenClash',download:'https://github.com/vernesong/OpenClash/releases/latest',guide:'在“配置订阅”中添加此地址，关闭在线订阅转换，启用自动更新；保留路由器现有 DNS 和运行模式设置。'}
};
const platformClients = {windows:['verge','flclash','clashmi','party'],macos:['verge','flclash','clashmi','party'],android:['cmfa','flclash','clashmi'],ios:['clashmi_ios'],openclash:['openclash']};
function clientPicker(device){
 const area=document.createElement('div');area.className='client-picker';
 const row=document.createElement('div');row.className='client-choice';
 const label=document.createElement('label');label.textContent='使用的客户端';
 const select=document.createElement('select');select.setAttribute('aria-label',(device.label||names[device.id])+' 使用的客户端');
 for(const id of platformClients[device.platform]||[]){const option=document.createElement('option');option.value=id;option.textContent=clientCatalog[id].name;select.append(option);}
 label.append(select);
 const download=document.createElement('a');download.className='client-download';download.target='_blank';download.rel='noopener noreferrer';download.textContent=device.platform==='ios'?'App Store 下载 ↗':'官方下载 ↗';
 const guide=document.createElement('p');guide.className='client-guide';
 const update=()=>{const client=clientCatalog[select.value];if(!client)return;download.href=client.download;download.setAttribute('aria-label','下载 '+client.name);guide.textContent=client.guide;};
 select.onchange=update;update();row.append(label,download);area.append(row,guide);return area;
}

function notice(message,error=false){const target=el('login').hidden?el('notice'):el('login-notice');for(const id of ['notice','login-notice'])el(id).textContent='';target.textContent=message;target.classList.toggle('error',error);document.querySelectorAll('.dialog-notice').forEach(n=>n.remove());const dialog=document.querySelector('dialog[open]');if(dialog&&message){el('notice').textContent='';const n=document.createElement('p');n.className='dialog-notice'+(error?' error':'');n.setAttribute('role','status');n.textContent=message;dialog.append(n);}}
function loginView(){el("session-progress").hidden=true;factorReset();loginStep(false);csrf='';el('notice').textContent='';document.querySelectorAll('dialog[open]').forEach(d=>d.close());el('login').hidden=false;el('panel').hidden=true;el('logout').hidden=true;el('devices').replaceChildren();el('qr-image').removeAttribute('src');qrDevice=null;el('password-form').reset();el('password-form').querySelectorAll('input[name]').forEach(i=>i.type='password');el('airport-form').reset();}
async function api(path,data){const response=await fetch('/admin/api/'+path,{method:data?'POST':'GET',credentials:'same-origin',cache:'no-store',headers:data?{'Content-Type':'application/json','X-CSRF-Token':csrf}:{},body:data?JSON.stringify(data):undefined});const result=await response.json();if(response.status===401){if(path==='login')throw new Error(result.error||'账号或密码错误');loginView();const error=new Error('请登录后继续管理订阅。');error.unauthorized=true;throw error;}if(!response.ok)throw new Error(result.error||'操作未完成，请稍后重试');return result;}
async function task(action,options={}){if(busy)return;busy=true;const loginButton=el('login-submit');if(options.login||options.initial){loginButton.textContent=options.initial?'正在连接…':'正在登录…';loginButton.classList.add('loading');el('login-form').setAttribute('aria-busy','true');}document.querySelectorAll('button:not([data-tab]):not([data-close])').forEach(b=>b.disabled=true);el('panel').setAttribute('aria-busy','true');try{await action();}catch(error){notice(options.initial&&error.unauthorized?'':error.message,!error.unauthorized);}finally{busy=false;document.querySelectorAll('button').forEach(b=>b.disabled=false);el('panel').removeAttribute('aria-busy');loginButton.textContent=el('login-code').hidden?'登录订阅中心 →':'验证并登录';loginButton.classList.remove('loading');el('login-form').removeAttribute('aria-busy');}}
function time(value,dateOnly=false){return value?new Date(value).toLocaleString('zh-CN',{timeZone:'Asia/Shanghai',year:'numeric',month:'2-digit',day:'2-digit',...(dateOnly?{}:{hour:'2-digit',minute:'2-digit'}),hour12:false}):'暂无数据';}
function gib(value){return value==null?'—':(value/1073741824).toFixed(1);}
function tab(id){if(id!=='security-view')factorReset();document.querySelectorAll('.view').forEach(v=>v.hidden=v.id!==id);document.querySelectorAll('[data-tab]').forEach(b=>{b.classList.toggle('active',b.dataset.tab===id);if(b.dataset.tab===id)b.setAttribute('aria-current','page');else b.removeAttribute('aria-current');});}
function button(text,callback,kind){const b=document.createElement('button');b.type='button';b.textContent=text;if(kind)b.className=kind;b.onclick=callback;return b;}
function confirmAction(title,message,accept='确认操作'){return new Promise(resolve=>{const dialog=el('confirm-dialog');el('confirm-title').textContent=title;el('confirm-message').textContent=message;el('confirm-accept').textContent=accept;el('confirm-accept').onclick=()=>dialog.close('yes');el('confirm-cancel').onclick=()=>dialog.close('no');dialog.onclose=()=>resolve(dialog.returnValue==='yes');dialog.returnValue='';dialog.showModal();el('confirm-cancel').focus();});}
async function copy(device){try{await navigator.clipboard.writeText(device.url);notice('已复制“'+(device.label||names[device.id])+'”的订阅地址，可粘贴到客户端。');}catch{notice('浏览器未允许复制，请展开地址后手动复制。',true);}}
function renderDevice(device){const label=device.label||names[device.id];const type=platforms[device.platform]||['设备',device.platform];const box=document.createElement('article');box.className='device';const head=document.createElement('div');head.className='device-top';const meta=document.createElement('div');const title=document.createElement('h3');title.textContent=label;const sub=document.createElement('div');sub.className='device-sub';sub.textContent=type[1]+' · Mihomo 配置';meta.append(title,sub);
 const traffic=document.createElement('div');traffic.className='device-sub';
 const v=device.traffic;
 const amount=n=>n>=1073741824?(n/1073741824).toFixed(2)+' GiB':(n/1048576).toFixed(1)+' MiB';
 traffic.textContent=v?('自建 · '+(v.enabled?'已启用':'已停用')+' · 本期 ↑ '+amount(v.up)+' ↓ '+amount(v.down)+' · '+(v.last?time(new Date(v.last).toISOString()):'暂无连接')):(device.dedicated?'自建 · 独立身份，暂未获取用量':'自建 · 共享身份');
 meta.append(traffic);
 head.append(meta);const actions=document.createElement('div');actions.className='device-actions';const reveal=document.createElement('div');reveal.className='device-url';reveal.hidden=true;const input=document.createElement('input');input.readOnly=true;input.setAttribute('aria-label',label+' 订阅地址');input.onclick=()=>input.select();reveal.append(input);const manage=button('管理',()=>{reveal.hidden=!reveal.hidden;input.value=reveal.hidden?'':device.url;manage.textContent=reveal.hidden?'管理':'收起';manage.setAttribute('aria-expanded',String(!reveal.hidden));},'quiet manage');manage.setAttribute('aria-expanded','false');actions.append(button(device.backup_url?'复制主地址':'复制地址',()=>copy(device),'primary'),...(device.backup_url?[button('复制备用地址',()=>copy({...device,url:device.backup_url}))]:[]),button('二维码',()=>{qrDevice=device;el('qr-title').textContent=label;el('qr-status').textContent='正在生成二维码…';el('qr-image').hidden=true;el('qr-image').src='/admin/api/qr?id='+encodeURIComponent(device.id);el('qr-dialog').showModal();}),manage);const rotate=button('轮换此设备地址',async()=>{if(!await confirmAction('轮换“'+label+'”的地址？','主站立即撤销，同时通知备站。若备站不可达，旧地址可能持续有效到下次同步。请随后在此设备的客户端中替换新地址；已下载的节点凭据仍有效。停用自建身份请在自建服务器中禁用对应客户端。','轮换并撤销旧地址'))return;task(async()=>{notice('正在加密保存并撤销旧地址，请稍候…');const rotation=await api('rotate',{id:device.id,confirm:'REVOKE_OLD_URL'});await load();if(rotation.replica_revoked===false){notice('主站已撤销旧地址，备站撤销待确认，请检查备站同步。',true);return;}notice('旧地址已失效。请复制“'+label+'”的新地址并更新该设备客户端。');});},'danger');if(device.backup_url){
 const backup=input.cloneNode();backup.setAttribute('aria-label',label+' 备用地址');
 backup.placeholder='备用地址';backup.onclick=()=>backup.select();
 manage.addEventListener('click',()=>{backup.value=reveal.hidden?'':device.backup_url;});
 reveal.append(backup);
}reveal.append(rotate);reveal.classList.add('manage-area');box.append(head,clientPicker(device),actions,reveal);return box;}
function syncDetail(sync){
  if(sync.using_cache)return '机场刷新失败，已用缓存节点发布规则。';const recent='最近成功：'+time(sync.last_success_at);
  if(sync.ai_missing)return 'AI 默认组没有已验证节点，已保留上次配置。请重新验证。'+recent;
  const due=sync.ai_review_by;
  if(due && Date.parse(due+'T00:00:00Z')<=Date.now()+7*86400000)
    return '请在 '+due+' 前复验 AI 默认组节点。'+recent;
  return recent;
}
function modeNote(){
 el('mode-note').textContent=el('mode').value==='manual'?'只下载一次，加密保存节点。链接过期后仍能更新规则。':el('mode').dataset.daily==='true'?'每天自动更新，下载、校验或连通性抽测失败时保留上次节点。':'加密保存链接，每小时尝试获取最新节点。';
}
el('mode').onchange=modeNote;
async function probeReplica(){
 el('backup-health').textContent='正在检测…';
 el('backup-info').textContent='';
 try{
  const data=await api('replica',{});
  el('backup-health').textContent=data.unreachable?'连接失败':data.ok?'同步成功':'请检查同步';
  if(data.policy)el('backup-info').textContent='规则 '+data.policy+' · '+time(data.generated_at)+(data.using_cache?' · 使用缓存':'');
 }catch{el('backup-health').textContent='暂时无法检测';}
}
el('probe').onclick=probeReplica;
let factorEnabled=false, factorTimer;
function factorReset(){
 clearTimeout(factorTimer);
 el('factor-form').reset();
 el('recovery').textContent='';
 el('factor-image').removeAttribute('src');
 el('factor-bind').hidden=true;
 el('factor-cancel').hidden=true;
 el('factor-password-label').hidden=false;
 el('factor-form').elements.password.required=true;
 el('factor-form').elements.saved.required=false;
 el('factor-code-label').hidden=!factorEnabled;
 el('factor-form').elements.code.required=factorEnabled;
 el('factor-status').textContent=factorEnabled?'已启用':'未启用';
 el('factor-submit').textContent=factorEnabled?'关闭两步验证':'开始绑定';
 el('factor-note').textContent=factorEnabled?'登录时需要验证器的动态口令。关闭需验证密码和当前口令。':'使用手机身份验证器扫码绑定，仅保护管理页登录，不影响订阅。';
}
el('factor-cancel').onclick=factorReset;
el('factor-form').onsubmit=async event=>{
 event.preventDefault();
 const form=event.target;
 const action=factorEnabled?'disable':el('factor-bind').hidden?'start':'confirm';
 if(action==='disable'&&!await confirmAction('关闭两步验证？','下次登录仅需密码。','确认关闭'))return;
 task(async()=>{
  const {password,code}=Object.fromEntries(new FormData(form));
  const data={action,password,code};
  form.elements.password.value='';form.elements.code.value='';
  const result=await api('factor',data);
  if(action==='start'){
   el('factor-bind').hidden=false;el('factor-cancel').hidden=false;
   el('factor-password-label').hidden=true;form.elements.password.required=false;
   el('factor-image').src='/admin/api/factor-qr';
   el('recovery').textContent=result.recovery;
   el('factor-code-label').hidden=false;form.elements.code.required=true;
   form.elements.saved.required=true;el('factor-submit').textContent='验证并启用';
   factorTimer=setTimeout(factorReset,300000);
   notice('请扫码并保存恢复码，再输入动态口令。');
  }else{
   loginView();notice(action==='confirm'?'已启用。请等下一组口令再登录。':'已关闭两步验证，请重新登录。');
  }
 });
};
function renderSettings(state){
 factorEnabled=state.totp_enabled;factorReset();
 const sources=state.sources;
 const select=el('source');
 const previous=select.value;
 select.replaceChildren(...sources.map(s=>new Option((s.name||s.id)+' · '+(s.self_hosted?'自建线路':s.standby?'备用机场':'主机场'),s.id)));
 if(sources.some(s=>s.id===previous))select.value=previous;
 const primary=sources.find(s=>!s.standby);
 if(primary)el('quota-detail').textContent=(primary.name||primary.id)+' · 用量快照 '+time(state.usage_observed_at);
 select.onchange=()=>{
  const s=sources.find(x=>x.id===select.value);
  if(!s)return;
  el('airport-form').elements.url.value='';
  el('mode').dataset.daily=String(s.daily);el('mode').value=s.mode;modeNote();
  el('current-mode').textContent=(s.name||s.id)+' · '+(s.mode==='manual'?'手动导入':'自动订阅');
  el('source-info').textContent='已保存 '+s.count+' 个节点 · '+(s.mode==='manual'?'仅手动刷新节点':s.daily?'每天自动更新，失败时保留上次节点':'每小时尝试更新');
  el('current-time').textContent='上次导入 · '+(s.imported_at?time(s.imported_at):'历史快照，时间未知')+(s.standby?'':' ｜ 用量快照 · '+time(state.usage_observed_at));
 };
 select.onchange();
 el('rule-info').textContent='当前版本 '+state.policy+' · '+syncDetail(state.last_sync);
 el('main-health').textContent=state.last_sync.ok?'同步成功':'请检查同步';
 el('main-info').textContent='订阅端口 '+(new URL(state.devices[0].url).port||'443')+' · 规则 '+state.policy+' · '+time(state.generated_at);
 el('probe').hidden=!state.replica;
 if(state.replica)probeReplica();else el('backup-health').textContent='尚未配置';
}
async function load(){const state=await api('state');csrf=state.csrf;el('session-progress').hidden=true;el('login').hidden=true;el('panel').hidden=false;el('logout').hidden=false;const hasQuota=state.total_bytes>0&&state.remaining_bytes!=null;const percent=hasQuota?Math.min(100,Math.max(0,state.remaining_bytes/state.total_bytes*100)):null;el('quota-number').replaceChildren(document.createTextNode(gib(state.remaining_bytes)));const unit=document.createElement('small');unit.textContent=' / '+gib(state.total_bytes)+' GiB';el('quota-number').append(unit);el('quota-percent').textContent=hasQuota?percent.toFixed(1)+'% 剩余':'机场未提供';el('quota-progress').value=percent||0;el('quota-progress').hidden=!hasQuota;el('quota-detail').textContent='用量快照 · '+time(state.usage_observed_at);el('expiry').textContent=state.expiry_unix?time(state.expiry_unix*1000,true):'机场未提供';el('sync-state').textContent=state.last_sync.ok===true?'已同步':state.last_sync.ok===false?'需要检查':'等待首次同步';el('sync-dot').classList.toggle('ok',state.last_sync.ok===true);el('sync-time').textContent=syncDetail(state.last_sync);el('device-count').textContent=state.devices.length;el('devices').replaceChildren(...state.devices.map(renderDevice));el('source-time').textContent='机场数据获取时间：'+time(state.usage_observed_at)+'（北京时间）';renderSettings(state);el('release-info').textContent='当前发布版本：'+state.release;return state;}
document.querySelectorAll('[data-tab]').forEach(b=>b.onclick=()=>tab(b.dataset.tab));document.querySelectorAll('[data-close]').forEach(b=>b.onclick=()=>el(b.dataset.close).close());el('qr-dialog').addEventListener('close',()=>{el('qr-image').removeAttribute('src');qrDevice=null;});el('qr-image').onload=()=>{el('qr-image').hidden=false;el('qr-status').textContent='二维码仅在本服务生成，请勿公开分享。';};el('qr-image').onerror=()=>{el('qr-image').hidden=true;el('qr-status').textContent='二维码暂时无法加载，请刷新页面后重试，或复制最新地址导入。';};el('qr-copy').onclick=()=>qrDevice&&copy(qrDevice);el('add-open').onclick=()=>el('add-dialog').showModal();
const loginForm=el('login-form');
function loginStep(required){
 const input=loginForm.elements.code;
 input.value='';
 input.disabled=!required;
 input.required=required;
 el('login-code').hidden=!required;
 el('login-submit').textContent=required?'验证并登录':'登录订阅中心 →';
 if(required)input.focus();
}
for(const input of [loginForm.elements.username,loginForm.elements.password]){
 input.oninput=()=>{if(!el('login-code').hidden){loginStep(false);notice('');}};
}
loginForm.onsubmit=event=>{
 event.preventDefault();
 task(async()=>{
  const data=Object.fromEntries(new FormData(loginForm));
  notice('');
  loginForm.elements.code.value='';
  const result=await api('login',data);
  if(result.requires_code){
   if(data.username===loginForm.elements.username.value&&loginForm.elements.password.value===data.password){
    loginStep(true);
    notice('请输入验证器中的 6 位动态口令，或使用一次性恢复码。');
   }
   return;
  }
  csrf=result.csrf;
  el('login').hidden=true;
  loginForm.elements.password.value='';
  loginStep(false);
  tab('devices-view');
  await openPanel();
 },{login:true});
};
el('refresh').onclick=()=>task(async()=>{notice('正在读取最新记录…');await load();notice('页面数据已更新。');});
el('sync').onclick=()=>task(async()=>{notice('正在同步规则并校验配置，通常需要十几秒…');await api('sync',{});await load();notice('同步成功。各设备刷新订阅后即可获取新版配置。');});
el('add-form').onsubmit=event=>{event.preventDefault();task(async()=>{notice('正在为设备创建独立地址…');await api('add',Object.fromEntries(new FormData(event.target)));event.target.reset();el('add-dialog').close();await load();notice('设备已添加，现在可以复制地址或扫码导入。');});};
el('airport-form').onsubmit=async event=>{
 event.preventDefault();
 const form=event.target;
 const data=Object.fromEntries(new FormData(form));
 data.url=data.url.trim();
 const target=el('source').selectedOptions[0].textContent;
 if(!await confirmAction('更新“'+target+'”？','只替换该来源的节点，设备地址保持不变。','确认更新'))return;
 task(async()=>{
  notice('正在导入并验证各平台配置…');
  form.elements.url.value='';
  const result=await api('airport',data);
  await load();
  notice(result.requires_sync?'已加密保存，发布未完成，请稍后立即同步。':'节点已更新，备站将在下次同步时更新。',result.requires_sync);
 });
};
el('show-passwords').onchange=event=>{el('password-form').querySelectorAll('input[name]').forEach(input=>input.type=event.target.checked?'text':'password');};
el('password-form').onsubmit=event=>{event.preventDefault();const form=event.target;const data=Object.fromEntries(new FormData(form));if(data.new_password!==data.confirm_password){notice('两次输入的新密码不一致。',true);form.elements.confirm_password.focus();return;}task(async()=>{notice('正在验证当前密码并保存…');await api('password',data);form.reset();form.querySelectorAll('input[name]').forEach(input=>input.type='password');loginView();notice('密码已修改，所有管理会话已退出。请使用新密码登录。');el('login-form').elements.password.focus();});};
el('logout').onclick=()=>task(async()=>{await api('logout',{});loginView();notice('已安全退出登录。');});
async function openPanel(){
 const progress=el('session-progress');
 progress.hidden=false;
 el('session-title').textContent=csrf?'验证成功，正在加载订阅…':'正在检查登录状态…';
 el('session-detail').textContent='';
 el('session-retry').hidden=true;
 try{
  await load();
  notice('');
 }catch(error){
  if(error.unauthorized){
   notice('');
   return;
  }
  if(progress.hidden)throw error;
  el('session-title').textContent=csrf?'已登录，暂时无法加载订阅':'暂时无法检查登录状态';
  el('session-detail').textContent=error.message;
  el('session-retry').hidden=false;
 }
}
el('session-retry').onclick=()=>task(openPanel);
task(openPanel,{initial:true});
