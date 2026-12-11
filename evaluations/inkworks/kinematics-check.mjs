// Independently transcribed mathematical expressions from public Inkworks 1.1.0.
// Pin: 8769b7d4191088a94448294d7bd28ae84d34906c.
// This checks numerical consistency only; it does not run upstream modules.
import assert from 'node:assert/strict';
const rad=Math.PI/180,mod=(a,n)=>((a%n)+n)%n,near=(a,b,t=1e-9)=>Math.abs(a-b)<t;
const x=(a,R,L)=>R*Math.cos(a*rad)+Math.sqrt(L*L-(R*Math.sin(a*rad))**2);
const angles=Array.from({length:721},(_,i)=>i);
const sx=a=>x(a,.8,2.4);
const chamber=a=>.45+1.4+.3+.1-(x(a,.45,1.4)+.3);
const h=a=>(1-Math.cos(a*rad))/2;
const open=t=>{const ho=1.06/(t+1)-.06;return ho<=.002?359.5:360-Math.acos(Math.max(-1,Math.min(1,1-2*ho)))/rad;};
const barrel=(a,t)=>a<180?Math.max(.97,(t+1)*.06/(.06+h(a))):Math.min(1.06/(.06+h(a)),t+1);
const pressures=[.4,1,2,4,6,8,10];
const off=[0,540,180,360], firing=off.map((o,i)=>({c:i+1,t:mod(345+o,720)})).sort((a,b)=>a.t-b.t).map(v=>v.c);
const start=firing.indexOf(1),order=firing.slice(start).concat(firing.slice(0,start));
const tests=[
["K01 starter dead centres",near(sx(0),3.2)&&near(sx(180),1.6)],
["K02 starter rod length across 721 samples",angles.every(a=>near(Math.hypot(sx(a)-.8*Math.cos(a*rad),.8*Math.sin(a*rad)),2.4))],
["K03 starter periodicity",angles.every(a=>near(sx(a),sx(a+360)))],
["K04 starter monotonic return/push",angles.slice(0,180).every(a=>sx(a+1)<=sx(a))&&angles.slice(180,360).every(a=>sx(a+1)>=sx(a))],
["K05 engine compression ratio",near(chamber(180)/chamber(0),10)],
["K06 engine positive chamber across 721 samples",angles.every(a=>chamber(a)>0)],
["K07 engine firing sequence",order.join(",")==="1,3,4,2"],
["K08 engine one cylinder in power phase",angles.every(a=>off.filter(o=>{const p=mod(a-o,720);return p>=360&&p<540}).length===1)],
["K09 pump piston endpoints",near(h(0),0)&&near(h(180),1)&&near(h(360),0)],
["K10 pump valve opens later at higher pressure",pressures.every((t,i)=>i===0||open(t)>open(pressures[i-1]))],
["K11 pump pressure equality at opening",pressures.every(t=>near(1.06/(.06+h(open(t))),t+1))],
["K12 pump delivery pressure cap",pressures.every(t=>angles.slice(180,361).every(a=>barrel(a,t)<=t+1+1e-9))]
];
for (const [name,ok] of tests) { console.log(ok?'PASS':'FAIL',name); }
console.log(JSON.stringify({passed:tests.filter(x=>x[1]).length,total:tests.length,rodError:Math.max(...angles.map(a=>Math.abs(Math.hypot(sx(a)-.8*Math.cos(a*rad),.8*Math.sin(a*rad))-2.4))),ratio:chamber(180)/chamber(0),firingOrder:order,opening:pressures.map(t=>[t,open(t)])},null,2));
assert.ok(tests.every(x=>x[1]),'Numerical checks failed');
