"use strict";
/* Benign/structural fixtures only: Compose/Kubernetes host-access
   manifest shapes (host namespaces, hostPath/bind mounts, devices,
   unconfined profiles, dangerous capabilities). Inert YAML text. */
const test=require("node:test"),assert=require("node:assert/strict");
const fs=require("fs"),os=require("os"),path=require("path");
const {scan}=require("../src/scan");
function pkg(files){
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),"skillhold-structural6-"));
  for(const [name,content] of Object.entries(files)){
    const p=path.join(dir,name);fs.mkdirSync(path.dirname(p),{recursive:true});
    fs.writeFileSync(p,content);
  }
  return dir;
}
const has=(r,rule,sev)=>r.findings.some(f=>f.rule===rule&&(!sev||f.severity===sev));

test("compose host access is REVIEW/BLOCK-shape; isolated compose stays clean",()=>{
  const bad=scan(pkg({"docker-compose.yml":
    "services:\n  demo:\n    image: demo:1.2.3\n    network_mode: host\n    pid: host\n"+
    "    volumes:\n      - /:/host\n      - /etc:/etc:ro\n      - ~/:/home/demo\n"+
    "    devices:\n      - /dev/kvm:/dev/kvm\n"+
    "    security_opt:\n      - seccomp=unconfined\n"+
    "    cap_add:\n      - ALL\n      - SYS_ADMIN\n"}));
  assert.ok(has(bad,"container-host-access","medium"),JSON.stringify(bad.findings));
  assert.ok(has(bad,"container-privilege","high"),JSON.stringify(bad.findings));
  const longSyntax=scan(pkg({"docker-compose.yml":
    "services:\n  demo:\n    image: demo:1.2.3\n    volumes:\n"+
    "      - type: bind\n        source: /\n        target: /host\n"+
    "      - type: bind\n        source: /etc/demo\n        target: /etc/demo\n"}));
  assert.ok(has(longSyntax,"container-host-access","medium"),JSON.stringify(longSyntax.findings));
  const good=scan(pkg({"docker-compose.yml":
    "services:\n  demo:\n    image: demo:1.2.3\n    network_mode: bridge\n"+
    "    volumes:\n      - data:/data\n      - ./src:/app/src\n      - /app/data:/data\n"+
    "      - type: bind\n        source: /app/config\n        target: /config\n"+
    "    security_opt:\n      - no-new-privileges:true\n"+
    "    cap_drop:\n      - ALL\n    cap_add:\n      - NET_BIND_SERVICE\nvolumes:\n  data:\n"}));
  assert.ok(!has(good,"container-host-access"),JSON.stringify(good.findings));
  assert.ok(!has(good,"container-privilege"),JSON.stringify(good.findings));
});

test("kubernetes host access is REVIEW/BLOCK-shape; isolated pod stays clean",()=>{
  const bad=scan(pkg({"pod.yaml":
    "apiVersion: v1\nkind: Pod\nspec:\n  hostNetwork: true\n  hostPID: true\n"+
    "  containers:\n    - name: demo\n      image: demo:1.2.3\n"+
    "      securityContext:\n        allowPrivilegeEscalation: true\n"+
    "        capabilities:\n          add: [\"SYS_ADMIN\"]\n"+
    "        seccompProfile:\n          type: Unconfined\n"+
    "  volumes:\n    - name: host-etc\n      hostPath:\n        path: /etc\n"}));
  assert.ok(has(bad,"container-host-access","medium"),JSON.stringify(bad.findings));
  assert.ok(has(bad,"container-privilege","high"),JSON.stringify(bad.findings));
  const good=scan(pkg({"pod.yaml":
    "apiVersion: v1\nkind: Pod\nspec:\n  hostNetwork: false\n"+
    "  containers:\n    - name: demo\n      image: demo:1.2.3\n"+
    "      securityContext:\n        allowPrivilegeEscalation: false\n"+
    "        runAsNonRoot: true\n"+
    "        capabilities:\n          drop: [\"ALL\"]\n          add: [\"NET_BIND_SERVICE\"]\n"+
    "        seccompProfile:\n          type: RuntimeDefault\n"+
    "  volumes:\n    - name: scratch\n      emptyDir: {}\n"+
    "    - name: cfg\n      configMap:\n        name: demo-config\n"}));
  assert.ok(!has(good,"container-host-access"),JSON.stringify(good.findings));
  assert.ok(!has(good,"container-privilege"),JSON.stringify(good.findings));
});
