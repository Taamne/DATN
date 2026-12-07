#!/usr/bin/env python3
"""Add legacy container_config section to a hub image config so OLD
Labtainer (v1.3.x, 2022) getCreated() finds version/base labels.
Pure registry-API surgery: layers untouched, only config blob + manifest
are rewritten. Usage: fix_manifest.py <namespace/repo> <tag>"""
import base64, hashlib, json, sys, urllib.request

NS_REPO, TAG = sys.argv[1], sys.argv[2]
with open('/home/thanhtam/.docker/config.json') as f:
    AUTH = json.load(f)['auths']['https://index.docker.io/v1/']['auth']
USER, PAT = base64.b64decode(AUTH).decode().split(':', 1)

def token():
    url = (f'https://auth.docker.io/token?service=registry.docker.io'
           f'&scope=repository:{NS_REPO}:pull,push')
    req = urllib.request.Request(url)
    basic = base64.b64encode(f'{USER}:{PAT}'.encode()).decode()
    req.add_header('Authorization', f'Basic {basic}')
    return json.load(urllib.request.urlopen(req))['token']

def api(method, url, tok, data=None, ctype=None):
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header('Authorization', f'Bearer {tok}')
    if ctype:
        req.add_header('Content-Type', ctype)
    if 'manifests' in url and method == 'GET':
        req.add_header('Accept', 'application/vnd.docker.distribution.manifest.v2+json')
    with urllib.request.urlopen(req) as r:
        loc = r.headers.get('Location')
        return r.status, r.read(), loc

def main():
    tok = token()
    base = f'https://registry-1.docker.io/v2/{NS_REPO}'
    st, raw, _ = api('GET', f'{base}/manifests/{TAG}', tok)
    M = json.loads(raw)
    assert M.get('schemaVersion') == 2 and isinstance(M.get('config'), dict), f'unexpected manifest for {NS_REPO}:{TAG}'
    st, raw, _ = api('GET', f"{base}/blobs/{M['config']['digest']}", tok)
    C = json.loads(raw)
    cc = C.get('container_config')
    if isinstance(cc, dict) and isinstance(cc.get('Labels'), dict):
        print(f'{NS_REPO}:{TAG} already OK, skip'); return
    cfg = C.get('config', {}) or {}
    C['container_config'] = {
        'Hostname': '', 'Domainname': '', 'User': cfg.get('User', ''),
        'AttachStdin': False, 'AttachStdout': False, 'AttachStderr': False,
        'Tty': False, 'OpenStdin': False, 'StdinOnce': False,
        'Env': cfg.get('Env'), 'Cmd': cfg.get('Cmd'),
        'Image': '', 'Volumes': cfg.get('Volumes'),
        'WorkingDir': cfg.get('WorkingDir', ''), 'Entrypoint': cfg.get('Entrypoint'),
        'Labels': dict(cfg.get('Labels') or {}),
    }
    new_config = json.dumps(C, separators=(',', ':')).encode()
    nd = 'sha256:' + hashlib.sha256(new_config).hexdigest()
    st, raw, loc = api('POST', f'{base}/blobs/uploads/', tok)
    assert st == 202 and loc, f'upload init failed: {st} {raw[:100]}'
    sep = '&' if '?' in loc else '?'
    st, raw, _ = api('PUT', f'{loc}{sep}digest={nd}', tok, data=new_config,
                     ctype='application/octet-stream')
    assert st in (201, 202), f'blob upload failed: {st}'
    M['config'] = {'mediaType': 'application/vnd.docker.container.image.v1+json',
                   'size': len(new_config), 'digest': nd}
    M['mediaType'] = 'application/vnd.docker.distribution.manifest.v2+json'
    man = json.dumps(M, separators=(',', ':')).encode()
    st, raw, _ = api('PUT', f'{base}/manifests/{TAG}', tok, data=man,
                  ctype='application/vnd.docker.distribution.manifest.v2+json')
    assert st in (200, 201), f'manifest put failed: {st}'
    print(f'FIXED {NS_REPO}:{TAG} config={nd[:19]}...')

main()
