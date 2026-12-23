'use strict';
const $ = id => document.getElementById(id);
const {analyze, demo} = window.SecureLens;
let report = null;
const label = {met:'MET',review:'REVIEW',missing:'MISSING','not-observed':'NOT OBSERVED'};
function renderFindings() {
  const filter = $('filter').value;
  $('findings').replaceChildren();
  const selected = report.checks.filter(c=>filter==='all'||(filter==='attention'&&['missing','review'].includes(c.state))||c.state===filter);
  if (!selected.length) { const p=document.createElement('p');p.className='muted';p.textContent='No matching findings.';$('findings').append(p); }
  for (const check of selected) {
    const item=document.createElement('article');item.className='finding';
    const top=document.createElement('div');top.className='finding-top';
    const title=document.createElement('h4');title.textContent=check.title;
    const state=document.createElement('span');state.className='state '+check.state;state.textContent=label[check.state];
    top.append(title,state);
    const details=document.createElement('p');details.textContent=check.detail;
    const action=document.createElement('p');action.className='action';action.textContent=check.action;
    item.append(top,details,action);$('findings').append(item);
  }
}
function resetResults() {
  report=null;$('results').hidden=true;$('empty').hidden=false;$('export').disabled=true;$('filter').value='all';
}
function run() {
  $('error').hidden=true;
  try {
    report=analyze($('headers').value,$('scheme').value);
    // Never retain or export actual header fields or cookie values.
    report.target=$('target').value.trim();
    report.generatedAt=new Date().toISOString();
    $('score').textContent=report.coverage+'%';
    $('dial').style.borderColor=report.coverage===100?'#5ce0be':report.coverage>=50?'#f6c778':'#ff9b96';
    $('summary-title').textContent=report.target||'Configuration coverage';
    $('summary-text').textContent=report.met+' of '+report.applicable+' applicable checks met'+(report.status?' · HTTP '+report.status:'')+'.';
    $('met').textContent=report.met;$('missing').textContent=report.missing;$('review').textContent=report.review;
    $('results').hidden=false;$('empty').hidden=true;$('export').disabled=false;$('filter').value='all';renderFindings();
  } catch(e) {resetResults();$('error').textContent=e.message;$('error').hidden=false;}
}
$('analyze').addEventListener('click',run);
$('load-demo').addEventListener('click',()=>{$('headers').value=demo.mixed;$('target').value='Example response (sample data)';$('scheme').value='https';run();});
$('clear').addEventListener('click',()=>{$('headers').value='';$('target').value='';$('scheme').value='unknown';$('error').hidden=true;resetResults();});
$('filter').addEventListener('change',()=>{if(report)renderFindings();});
for(const id of ['headers','scheme','target']) $(id).addEventListener('input',()=>{if(report)resetResults();$('error').hidden=true;});
$('export').addEventListener('click',()=>{
  if(!report)return;
  const blob=new Blob([JSON.stringify({tool:'SecureLens',version:'1.0',...report,disclaimer:'Heuristic configuration checks, not a security certification.'},null,2)],{type:'application/json'});
  const url=URL.createObjectURL(blob),a=document.createElement('a');a.href=url;a.download='securelens-report.json';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
});
