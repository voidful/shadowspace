// ShadowSpace 網站動態：黑洞背景（WebGL）與分流示意圖（Canvas 2D）。沒有外部相依。
(() => {
  'use strict';

  const root = document.documentElement;
  const reduced = matchMedia('(prefers-reduced-motion: reduce)');
  const small = matchMedia('(max-width: 760px)');
  const tall = matchMedia('(max-width: 760px), (max-width: 1100px) and (orientation: portrait)');
  const lerp = (a, b, t) => a + (b - a) * t;
  const clamp = (v, a, b) => Math.min(b, Math.max(a, v));
  const smooth = (t) => t * t * (3 - 2 * t);

  let paused = false;
  try { paused = localStorage.getItem('motion') === 'off'; } catch { /* 私密瀏覽 */ }
  const isStill = () => paused || reduced.matches;
  const onMotionChange = [];

  // ── 暫停鈕 ────────────────────────────────────────────────
  const toggle = document.querySelector('.motion-toggle');
  function syncToggle() {
    root.classList.toggle('still', isStill());
    toggle.hidden = reduced.matches;
    toggle.setAttribute('aria-pressed', String(paused));
    onMotionChange.forEach((fn) => fn());
  }
  toggle.addEventListener('click', () => {
    paused = !paused;
    try { localStorage.setItem('motion', paused ? 'off' : 'on'); } catch { /* 私密瀏覽 */ }
    syncToggle();
  });
  reduced.addEventListener('change', syncToggle);

  // ── 黑洞 ──────────────────────────────────────────────────
  // 每個像素沿史瓦西時空的光線路徑往回追：光線會彎，所以盤面後側會浮到黑洞上方。
  // 長度單位為史瓦西半徑。
  const VERT = 'attribute vec2 p;void main(){gl_Position=vec4(p,0.,1.);}';
  const FRAG = `
precision highp float;
uniform vec2 uRes;
uniform float uTime, uDim;
uniform vec4 uCam;   // 距離、仰角、滾轉、方位
uniform vec3 uView;  // 黑洞在畫面上的位置 x、y，與放大倍率
#define TAU 6.2831853
#define BOUND 14.

float h21(vec2 p){ p=fract(p*vec2(123.34,456.21)); p+=dot(p,p+45.32); return fract(p.x*p.y); }
vec3 h33(vec3 p){ p=fract(p*vec3(.1031,.1030,.0973)); p+=dot(p,p.yxz+33.33); return fract((p.xxy+p.yxx)*p.zyx); }

float ringNoise(vec2 p, float period){
  vec2 i=floor(p), f=fract(p); f=f*f*(3.-2.*f);
  float y0=mod(i.y,period), y1=mod(i.y+1.,period);
  return mix(mix(h21(vec2(i.x,y0)),h21(vec2(i.x+1.,y0)),f.x),
             mix(h21(vec2(i.x,y1)),h21(vec2(i.x+1.,y1)),f.x),f.y);
}
float gas(float r, float a){
  float u=fract(a/TAU);
  return ringNoise(vec2(r*1.7,u*5.),5.)*.42
       + ringNoise(vec2(r*4.6+7.,u*11.),11.)*.32
       + ringNoise(vec2(r*12.+3.,u*23.),23.)*.26;
}
vec3 heat(float x){
  vec3 c=mix(vec3(.010,.022,.13),vec3(.035,.20,.86),smoothstep(0.,.42,x));
  c=mix(c,vec3(.36,.74,1.),smoothstep(.36,.82,x));
  return mix(c,vec3(1.,.985,.96),smoothstep(.78,1.45,x));
}
vec4 disc(vec3 p, vec3 rd){
  float r=length(p.xz), a=atan(p.z,p.x);
  if(r<2.4||r>13.6) return vec4(0.);
  float om=1.25*pow(3./r,1.5);
  float s=uTime/10., f1=fract(s), f2=fract(s+.5);
  float n=mix(gas(r,a-om*f1*10.),gas(r+19.,a-om*f2*10.),abs(f1*2.-1.));
  float body=smoothstep(2.55,3.25,r)*(1.-smoothstep(5.6,11.6,r));
  float v=sqrt(.5/(r-1.));
  float mu=dot(vec2(-sin(a),cos(a)),-rd.xz);
  float g=sqrt(max(0.,1.-1.5/r))/(1.-v*mu);
  float dens=body*smoothstep(mix(.34,.18,uDim),.86,n+.20*body);
  float t=pow(3./r,.72)*g;
  vec3 col=heat(t*(.62+.66*n))*pow(g,2.4)*dens*2.1;
  col+=vec3(.95,.34,.12)*dens*.20*smoothstep(.82,.45,g)*smoothstep(3.2,6.5,r);
  float alpha=dens*.86;
  // 封包：沿軌道前進、拖著尾巴的光點
  for(int i=0;i<6;i++){
    float k=float(i), pr=4.3+k*1.62, po=1.25*pow(3./pr,1.5)*1.35;
    float behind=mod(uTime*po+k*2.39996-a,TAU);
    float w=(r-pr)/(.045+.012*k);
    float line=exp(-w*w), ahead=(TAU-behind)*pr*4.5;
    float tail=exp(-behind*(1.5+.15*k))+exp(-ahead*ahead);
    vec3 pc=mix(vec3(.25,.62,1.),vec3(1.),min(1.,exp(-behind*16.)+exp(-ahead*ahead)));
    col+=pc*line*(tail*1.5+.035)*g*g;
    alpha=max(alpha,line*tail*.8);
  }
  return vec4(col,clamp(alpha,0.,1.));
}
vec3 stars(vec3 d){
  vec3 c=vec3(0.);
  for(int l=0;l<2;l++){
    float sc=l==0?34.:74.;
    vec3 q=d*sc, id=floor(q), h=h33(id+float(l)*31.);
    vec3 sp=(id+.25+.5*h)/sc;
    float dist=length(cross(d,normalize(sp)))*sc;
    float on=step(l==0?.91:.86,h.x);
    float tw=.72+.28*sin(uTime*(.6+h.y*1.7)+h.z*TAU);
    float m=l==0?.9:.38;
    c+=on*m*tw*mix(vec3(.62,.79,1.),vec3(1.,.93,.84),step(.82,h.y))*smoothstep(l==0?.050:.066,.0,dist)*(.45+1.1*h.z);
  }
  float dust=sin(d.x*3.1+d.y*2.3)*sin(d.y*4.2-d.z*2.7+1.3)*.5+.5;
  return c+vec3(.006,.011,.030)*dust*dust*1.7;
}
void main(){
  vec2 uv=(gl_FragCoord.xy-.5*uRes)/uRes.y-uView.xy;
  float cr=cos(uCam.z), sr=sin(uCam.z); uv=mat2(cr,-sr,sr,cr)*uv;
  float ce=cos(uCam.y), se=sin(uCam.y);
  vec3 ro=uCam.x*vec3(ce*sin(uCam.w),se,ce*cos(uCam.w));
  vec3 f=normalize(-ro), rt=normalize(cross(f,vec3(0.,1.,0.))), up=cross(rt,f);
  vec3 rd=normalize(f*uView.z+rt*uv.x+up*uv.y);

  float tca=-dot(ro,rd);
  vec3 near=ro+rd*tca;
  float b=max(length(near),.001);
  vec3 col=vec3(0.); float alpha=0.; bool eaten=false;
  float bend=2./b;
  if(b<BOUND){
    float L=sqrt(BOUND*BOUND-b*b);
    bend*=1.-L/BOUND;
    vec3 p=ro+rd*(tca-L), v=rd, h=cross(p,v);
    float h2=dot(h,h);
    for(int i=0;i<STEPS;i++){
      float r=length(p);
      if(r<1.02){ eaten=true; break; }
      if(r>BOUND+.05&&dot(p,v)>0.) break;
      float dt=clamp((r-.85)*.15,.045,1.1);
      vec3 mid=p+v*dt*.5; float rm=length(mid);
      vec3 q=p+v*dt;
      vec3 acc=-1.5*h2*mid/(rm*rm*rm*rm*rm);
      v+=acc*dt; q+=acc*dt*dt*.5;
      if(p.y*q.y<0.){
        vec4 c=disc(mix(p,q,p.y/(p.y-q.y)),normalize(v));
        col+=(1.-alpha)*c.rgb; alpha+=(1.-alpha)*c.a;
      }
      float rx=length(q.xz);
      col+=(1.-alpha)*vec3(.020,.066,.22)*exp(-abs(q.y)*2.4)*smoothstep(2.6,4.,rx)*(1.-smoothstep(5.,12.,rx))*dt*.30;
      p=q;
      if(alpha>.985) break;
    }
    rd=normalize(v);
  }
  if(!eaten) col+=(1.-alpha)*stars(normalize(rd-near/b*bend));
  col*=uDim*mix(vec3(.42,.76,1.42),vec3(1.),smoothstep(.3,1.,uDim)); // 變暗時往藍色收，不會發灰
  col=(col*(2.51*col+.03))/(col*(2.43*col+.59)+.14);
  col=pow(clamp(col,0.,1.),vec3(1./2.2));
  col=max(col,vec3(.010,.016,.040));
  col+=(h21(gl_FragCoord.xy+fract(uTime)*61.)-.5)/255.;
  gl_FragColor=vec4(col,1.);
}`;

  // 每個區塊對應一個鏡頭位置；捲動時在相鄰兩個之間平順移動。
  // x、y：黑洞中心離畫面中央多遠（以畫面高度為 1）；zoom 越大看起來越近。
  const SHOTS = {
    hero:     { x: 0.36, y: 0.05, dist: 24, inc: 0.135, roll: -0.30, az: 0.0, zoom: 2.05, dim: 1.0 },
    product:  { x: 0.0,  y: 0.20, dist: 24, inc: 0.30,  roll: -0.12, az: 0.5, zoom: 2.20, dim: 0.42 },
    modes:    { x: 1.75, y: 0.60, dist: 24, inc: 0.45,  roll: 0.10,  az: 0.9, zoom: 1.90, dim: 0.42 },
    nodes:    { x: -1.6, y: 0.70, dist: 24, inc: 0.55,  roll: 0.35,  az: 1.3, zoom: 1.70, dim: 0.42 },
    travel:   { x: 1.50, y: -0.75, dist: 24, inc: 0.60, roll: 0.50,  az: 1.7, zoom: 1.70, dim: 0.42 },
    engines:  { x: -0.2, y: -1.55, dist: 24, inc: 0.80, roll: 0.55,  az: 2.1, zoom: 2.00, dim: 0.42 },
    download: { x: 0.0,  y: 0.0,  dist: 24, inc: 1.02,  roll: 0.45,  az: 2.6, zoom: 2.75, dim: 0.34 },
  };
  const TALL_SHOTS = {
    hero:     { x: 0.0, y: 0.255, zoom: 1.16, roll: -0.38 },
    product:  { x: 0.0, y: 0.30, zoom: 1.30 },
    download: { zoom: 1.95 },
  };

  function blackHole() {
    const canvas = document.querySelector('.space');
    const gl = canvas.getContext('webgl', { alpha: false, antialias: false, depth: false, powerPreference: 'high-performance' });
    if (!gl) return;

    const build = (type, src) => {
      const s = gl.createShader(type);
      gl.shaderSource(s, src); gl.compileShader(s);
      if (!gl.getShaderParameter(s, gl.COMPILE_STATUS)) throw new Error(gl.getShaderInfoLog(s));
      return s;
    };
    let uniforms;
    function setup() {
      const steps = small.matches ? 72 : 110;
      const prog = gl.createProgram();
      gl.attachShader(prog, build(gl.VERTEX_SHADER, VERT));
      gl.attachShader(prog, build(gl.FRAGMENT_SHADER, FRAG.replace('precision highp float;', `precision highp float;\n#define STEPS ${steps}`)));
      gl.linkProgram(prog);
      if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) throw new Error(gl.getProgramInfoLog(prog));
      gl.useProgram(prog);
      gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer());
      gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 3, -1, -1, 3]), gl.STATIC_DRAW);
      const loc = gl.getAttribLocation(prog, 'p');
      gl.enableVertexAttribArray(loc); gl.vertexAttribPointer(loc, 2, gl.FLOAT, false, 0, 0);
      uniforms = Object.fromEntries(['uRes', 'uTime', 'uDim', 'uCam', 'uView'].map((n) => [n, gl.getUniformLocation(prog, n)]));
    }
    try { setup(); } catch (e) { console.warn('黑洞背景無法啟動，改用靜態圖片', e); return; }

    // 解析度依畫面大小與實際速度調整，跑不動就降，不拖慢捲動。
    let quality = 1, width = 0, height = 0;
    function resize() {
      const w = canvas.clientWidth, h = canvas.clientHeight;
      if (!w || !h) return;
      const budget = small.matches ? 420e3 : 1500e3;
      const scale = Math.min(devicePixelRatio || 1, Math.sqrt(budget / (w * h))) * quality;
      width = Math.max(2, Math.round(w * scale)); height = Math.max(2, Math.round(h * scale));
      if (canvas.width !== width || canvas.height !== height) {
        canvas.width = width; canvas.height = height; gl.viewport(0, 0, width, height);
      }
    }

    let stops = [];
    function measure() {
      stops = Object.keys(SHOTS).map((name) => {
        const el = document.getElementById(name);
        const box = el.getBoundingClientRect();
        const shot = tall.matches ? { ...SHOTS[name], ...TALL_SHOTS[name] } : SHOTS[name];
        const first = name === 'hero';
        return { at: first ? 0 : box.top + scrollY + box.height / 2 - innerHeight / 2, shot };
      });
      const end = root.scrollHeight - innerHeight;
      stops.forEach((s) => { s.at = clamp(s.at, 0, end); });
    }
    function camera(y) {
      let i = 0;
      while (i < stops.length - 2 && y > stops[i + 1].at) i++;
      const a = stops[i], b = stops[i + 1];
      const t = smooth(clamp((y - a.at) / Math.max(1, b.at - a.at), 0, 1));
      const out = {};
      for (const k in a.shot) out[k] = lerp(a.shot[k], b.shot[k], t);
      return out;
    }

    const mouse = { x: 0, y: 0, tx: 0, ty: 0 };
    addEventListener('pointermove', (e) => {
      if (e.pointerType !== 'mouse') return;
      mouse.tx = e.clientX / innerWidth - 0.5; mouse.ty = e.clientY / innerHeight - 0.5;
    }, { passive: true });

    let time = 14, viewY = scrollY;
    function draw(cam) {
      gl.uniform2f(uniforms.uRes, width, height);
      gl.uniform1f(uniforms.uTime, time);
      gl.uniform1f(uniforms.uDim, cam.dim);
      gl.uniform4f(uniforms.uCam, cam.dist, cam.inc + mouse.y * 0.10, cam.roll, cam.az + mouse.x * 0.22);
      gl.uniform3f(uniforms.uView, cam.x - mouse.x * 0.03, cam.y + mouse.y * 0.03, cam.zoom);
      gl.drawArrays(gl.TRIANGLES, 0, 3);
    }

    let frame = 0, last = 0, slow = 0, count = 0;
    function loop(now) {
      frame = requestAnimationFrame(loop);
      const gap = now - last;
      if (gap < 14) return;            // 120 Hz 螢幕也只畫 60 張
      last = now;
      if (gap < 200) {
        time += gap / 1000;
        slow += gap; count++;
        if (count === 45) {
          if (slow / count > 25 && quality > 0.4) { quality *= 0.8; resize(); }
          slow = 0; count = 0;
        }
      }
      viewY = lerp(viewY, scrollY, 1 - Math.pow(0.0015, Math.min(gap, 100) / 1000));
      mouse.x = lerp(mouse.x, mouse.tx, 0.05); mouse.y = lerp(mouse.y, mouse.ty, 0.05);
      draw(camera(viewY));
    }
    function still() {
      mouse.x = mouse.y = mouse.tx = mouse.ty = 0;
      draw(tall.matches ? { ...SHOTS.hero, ...TALL_SHOTS.hero } : SHOTS.hero);
    }
    function refresh() {
      cancelAnimationFrame(frame); frame = 0;
      resize(); measure();
      if (isStill()) { still(); } else if (!document.hidden) { last = performance.now(); frame = requestAnimationFrame(loop); }
      root.classList.add('space-ready');
    }
    let resizing = 0;
    new ResizeObserver(() => { clearTimeout(resizing); resizing = setTimeout(refresh, 80); }).observe(document.body);
    addEventListener('resize', () => { clearTimeout(resizing); resizing = setTimeout(refresh, 80); });
    document.addEventListener('visibilitychange', refresh);
    canvas.addEventListener('webglcontextlost', (e) => { e.preventDefault(); cancelAnimationFrame(frame); root.classList.remove('space-ready'); });
    canvas.addEventListener('webglcontextrestored', () => { setup(); refresh(); });
    onMotionChange.push(refresh);
    refresh();
  }

  // ── 分流示意圖 ────────────────────────────────────────────
  // 黑洞在中間：代理的路線從兩側彎過去，在後方的節點會合；直連走直線；拒絕的掉進去。
  const COLORS = { proxy: [96, 172, 255], direct: [84, 214, 146], reject: [255, 128, 104] };

  function routes() {
    const board = document.querySelector('.board');
    const canvas = board.querySelector('canvas');
    const ctx = canvas.getContext('2d');
    const rows = [...board.querySelectorAll('.request')].map((el, i) => ({
      el, i, y: 0, path: null, color: null, packets: [], wait: i * 0.4, hit: 0,
    }));
    const radios = [...document.querySelectorAll('input[name="mode"]')];
    const goalOf = (row) => row.el.dataset[radios.find((r) => r.checked).value];
    const rgba = (c, a) => `rgba(${c[0] | 0},${c[1] | 0},${c[2] | 0},${a})`;
    // 黑洞周圍的碎屑；用固定的數列產生，每次載入都一樣
    const pick = (n) => { const v = Math.sin(n) * 43758.5453; return v - Math.floor(v); };
    const dust = Array.from({ length: 150 }, (_, i) => ({
      a: pick(i * 12.9898) * 6.2832, r: 1.3 + 1.15 * pick(i * 78.233 + 1), size: 0.6 + 1.2 * pick(i * 37.719 + 2),
    }));
    let w = 0, h = 0, hx = 0, hy = 0, R = 0, spin = 0, nodeHit = 0, visible = false, frame = 0, last = 0;

    // 三次貝茲曲線：[y0, c1x, c1y, c2x, c2y, x1, y1]，起點 x 固定為 0
    function pathFor(r) {
      const goal = goalOf(r), up = r.y < hy ? -1 : 1, gap = Math.abs(r.y - hy);
      if (goal === 'reject') return [r.y, hx * 0.4, r.y, hx * 0.7, hy, hx - R * 1.15, hy];
      if (goal === 'direct') return [r.y, w * 0.33, r.y, w * 0.66, r.y, w - 14, r.y];
      return gap > h * 0.3
        ? [r.y, w * 0.52, r.y, w * 0.74, hy + up * gap * 0.50, w - 26, hy]
        : [r.y, w * 0.36, hy + up * gap * 1.25, w * 0.74, hy + up * gap * 1.45, w - 26, hy];
    }
    function layout() {
      const box = canvas.getBoundingClientRect();
      w = box.width; h = box.height;
      if (!w || !h) return;
      const dpr = Math.min(devicePixelRatio || 1, 2);
      canvas.width = Math.round(w * dpr); canvas.height = Math.round(h * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      rows.forEach((r) => { const b = r.el.getBoundingClientRect(); r.y = b.top + b.height / 2 - box.top; });
      hx = w * 0.56; hy = rows[2].y; R = clamp(h * 0.095, 26, 42);
      rows.forEach((r) => { r.path = pathFor(r); r.color = [...COLORS[goalOf(r)]]; });
    }
    function point(p, t) {
      const u = 1 - t, a = 3 * u * u * t, b = 3 * u * t * t, c = t * t * t;
      return [a * p[1] + b * p[3] + c * p[5], u * u * u * p[0] + a * p[2] + b * p[4] + c * p[6]];
    }
    function debris(front) {
      ctx.save(); ctx.translate(hx, hy); ctx.rotate(-0.30);
      for (const d of dust) {
        const a = d.a + spin * 2.6 / Math.pow(d.r, 1.5), z = Math.sin(a);
        if ((z > 0) !== front) continue;
        const hot = 1 - (d.r - 1.3) / 1.15, side = 0.62 - 0.38 * Math.cos(a);
        ctx.strokeStyle = `rgba(255,${120 + hot * 120 | 0},${92 + hot * 130 | 0},${(0.35 + hot * 0.6) * side})`;
        ctx.lineWidth = d.size;
        ctx.beginPath(); ctx.ellipse(0, 0, d.r * R, d.r * R * 0.30, 0, a - 0.20, a); ctx.stroke();
      }
      ctx.restore();
    }
    function hole() {
      const halo = ctx.createRadialGradient(hx, hy, R * 0.8, hx, hy, R * 2.4);
      halo.addColorStop(0, 'rgba(255,128,104,.34)'); halo.addColorStop(0.4, 'rgba(255,110,92,.10)'); halo.addColorStop(1, 'rgba(255,110,92,0)');
      ctx.fillStyle = halo; ctx.fillRect(hx - R * 2.4, hy - R * 2.4, R * 4.8, R * 4.8);
      debris(false);
      ctx.fillStyle = '#010208'; ctx.beginPath(); ctx.arc(hx, hy, R, 0, 7); ctx.fill();
      ctx.strokeStyle = 'rgba(255,214,198,.95)'; ctx.lineWidth = 1.6; ctx.beginPath(); ctx.arc(hx, hy, R, 0, 7); ctx.stroke();
      ctx.strokeStyle = 'rgba(255,150,122,.30)'; ctx.lineWidth = 6; ctx.beginPath(); ctx.arc(hx, hy, R + 3, 0, 7); ctx.stroke();
    }
    function ping(x, y, c, hit, size) {
      ctx.fillStyle = rgba(c, 1); ctx.beginPath(); ctx.arc(x, y, size, 0, 7); ctx.fill();
      if (hit > 0) {
        ctx.strokeStyle = rgba(c, hit * 0.9); ctx.lineWidth = 1.5;
        ctx.beginPath(); ctx.arc(x, y, size + 3 + (1 - hit) * 15, 0, 7); ctx.stroke();
      }
    }
    function paint(dt) {
      ctx.clearRect(0, 0, w, h);
      spin += dt;
      const k = dt ? 1 - Math.pow(0.006, dt) : 1;
      hole();
      for (const r of rows) {
        const goal = goalOf(r), to = pathFor(r), p = r.path;
        for (let i = 0; i < 7; i++) p[i] = lerp(p[i], to[i], k);
        r.color = r.color.map((v, i) => lerp(v, COLORS[goal][i], k));
        const g = ctx.createLinearGradient(0, 0, p[5], 0);
        g.addColorStop(0, rgba(r.color, 0.16)); g.addColorStop(1, rgba(r.color, 0.72));
        ctx.strokeStyle = g; ctx.lineWidth = 1.5; ctx.lineCap = 'butt';
        ctx.beginPath(); ctx.moveTo(0, p[0]); ctx.bezierCurveTo(p[1], p[2], p[3], p[4], p[5], p[6]); ctx.stroke();
        if (goal === 'direct') ping(p[5], p[6], r.color, r.hit, 4);
      }
      ping(w - 20, hy, COLORS.proxy, nodeHit, 6);
      ctx.strokeStyle = rgba(COLORS.proxy, 0.4); ctx.lineWidth = 1; ctx.beginPath(); ctx.arc(w - 20, hy, 12, 0, 7); ctx.stroke();
      ctx.lineCap = 'round';
      for (const r of rows) {
        if (dt) { r.wait -= dt; if (r.wait <= 0) { r.packets.push({ t: 0, fall: 0 }); r.wait = 1.25 + (r.i % 3) * 0.3; } }
        r.packets = r.packets.filter((q) => {
          if (q.fall) {                        // 掉進黑洞：繞圈、縮小、消失
            q.fall += dt * 1.15;
            if (q.fall >= 2) return false;
            const f = q.fall - 1, a = Math.PI + f * 9, rr = R * (1.15 - f * 1.05);
            ctx.strokeStyle = rgba([255, 200, 180], 1 - f); ctx.lineWidth = 3.4 * (1 - f) + 0.4;
            ctx.beginPath(); ctx.arc(hx, hy, Math.max(1, rr), a - 1.3 * (1 - f * 0.5), a); ctx.stroke();
            return true;
          }
          // 靠近黑洞時加速，像被重力拉過去
          let at = point(r.path, q.t);
          const near = Math.hypot(at[0] - hx, at[1] - hy) / R;
          q.t += dt * (0.34 + 0.75 / (1 + near * near * 0.25));
          if (q.t >= 1) {
            const goal = goalOf(r);
            if (goal === 'reject') { q.fall = 1; return true; }
            if (goal === 'proxy') nodeHit = 1; else r.hit = 1;
            return false;
          }
          at = point(r.path, q.t);
          const tail = Math.max(0, q.t - 0.16), from = point(r.path, tail);
          const trail = ctx.createLinearGradient(from[0], from[1], at[0], at[1]);
          trail.addColorStop(0, rgba(r.color, 0)); trail.addColorStop(0.8, rgba(r.color, 1)); trail.addColorStop(1, '#fff');
          ctx.strokeStyle = trail; ctx.lineWidth = 3;
          ctx.beginPath(); ctx.moveTo(from[0], from[1]);
          for (let s = 1; s <= 10; s++) { const c = point(r.path, lerp(tail, q.t, s / 10)); ctx.lineTo(c[0], c[1]); }
          ctx.stroke();
          ctx.fillStyle = '#fff'; ctx.beginPath(); ctx.arc(at[0], at[1], 2.6, 0, 7); ctx.fill();
          return true;
        });
        r.hit = Math.max(0, r.hit - dt * 1.7);
      }
      debris(true);
      nodeHit = Math.max(0, nodeHit - dt * 1.7);
    }
    function loop(now) {
      frame = requestAnimationFrame(loop);
      const dt = Math.min(0.05, (now - last) / 1000); last = now;
      if (w) paint(dt);
    }
    function refresh() {
      cancelAnimationFrame(frame);
      layout();
      if (isStill()) { rows.forEach((r) => { r.packets = []; r.hit = 0; }); nodeHit = 0; if (w) paint(0); }
      else if (visible && !document.hidden) { last = performance.now(); frame = requestAnimationFrame(loop); }
    }
    radios.forEach((r) => r.addEventListener('change', () => { if (isStill() && w) paint(0); }));
    new IntersectionObserver(([e]) => { visible = e.isIntersecting; refresh(); }, { rootMargin: '80px' }).observe(board);
    new ResizeObserver(refresh).observe(board);
    document.addEventListener('visibilitychange', refresh);
    onMotionChange.push(refresh);
  }

  syncToggle();
  blackHole();
  routes();
})();
