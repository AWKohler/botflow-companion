#!/usr/bin/env python3
"""Real Mac smoke test. Start the worker, then run with engine/.venv/bin/python.

Uses only a disposable test project and the simulators created for its sessions.
Tests build, stream, input, rebuild, and session deletion through the HTTP API.
"""
import asyncio
import base64
import io
import json
import os
from pathlib import Path
import tarfile
import time
import aiohttp

BASE = os.environ.get('BOTFLOW_SIMULATOR_TEST_URL', 'http://127.0.0.1:17322')
ORIGIN = 'https://botflow.io'
OUT = Path(os.environ.get('BOTFLOW_SIMULATOR_TEST_OUTPUT', '/tmp/botflow-local-smoke'))


def source(label='Local preview works'):
    files = {
        'project.yml': '''name: LocalSmoke
options:
  deploymentTarget:
    iOS: "17.0"
targets:
  LocalSmoke:
    type: application
    platform: iOS
    sources: [Sources]
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: io.botflow.local-smoke
        GENERATE_INFOPLIST_FILE: YES
        INFOPLIST_KEY_UILaunchScreen_Generation: YES
        INFOPLIST_KEY_UIApplicationSceneManifest_Generation: YES
''',
        'Sources/App.swift': '''import SwiftUI
@main struct LocalSmoke: App {
  var body: some Scene { WindowGroup { CounterView() } }
}
struct CounterView: View {
  @State var count = 0
  var body: some View {
    VStack(spacing: 28) {
      Text("LABEL").font(.title2)
      Button("Tap count: \\(count)") { count += 1 }
        .font(.title).frame(width: 280, height: 160).background(.blue).foregroundStyle(.white)
      Text("Built on this Mac").font(.caption)
    }.frame(maxWidth: .infinity, maxHeight: .infinity).background(.white)
  }
}
'''.replace('LABEL',label),
    }
    output=io.BytesIO()
    with tarfile.open(fileobj=output,mode='w:gz') as archive:
        for name, text in files.items():
            data=text.encode()
            item=tarfile.TarInfo(name); item.size=len(data)
            archive.addfile(item,io.BytesIO(data))
    return output.getvalue()


async def main():
    OUT.mkdir(exist_ok=True)
    async with aiohttp.ClientSession(headers={'Origin':ORIGIN}) as client:
        async with client.get(BASE+'/health') as response:
            health=await response.json()
            assert health['ready'], health['checks']
            print('Preflight:',health['xcodeVersion'],flush=True)
        async with client.post(BASE+'/connect') as response:
            token=(await response.json())['token']
        headers={'Authorization':'Bearer '+token}
        async with client.post(BASE+'/sessions',headers=headers,json={'projectId':'local-smoke','deviceModel':os.environ.get('BOTFLOW_SIMULATOR_TEST_DEVICE','iPhone-16-Pro'),'codec':os.environ.get('BOTFLOW_SIMULATOR_TEST_CODEC','h264')}) as response:
            session=await response.json()
            assert response.status==200,session
        sid=session['sessionId']
        print('Session:',sid,flush=True)
        frames=0; codec=None; build_ok=False; tapped=False; rebuilt=False
        try:
            async with client.ws_connect(session['wsUrl']) as ws:
                async def ping():
                    while True:
                        await asyncio.sleep(20)
                        await ws.send_json({'type':'ping'})
                ping_task=asyncio.create_task(ping())
                async with client.post(f'{BASE}/sessions/{sid}/build',headers=headers,data=source()) as response:
                    assert response.status==202,await response.text()
                deadline=time.monotonic()+600
                while time.monotonic()<deadline:
                    message=await ws.receive(timeout=180)
                    if message.type==aiohttp.WSMsgType.BINARY:
                        frames+=1
                        codec='h264'
                        with (OUT/'stream.h264').open('ab') as f: f.write(message.data[10:])
                    elif message.type==aiohttp.WSMsgType.TEXT:
                        event=json.loads(message.data)
                        with (OUT/'events.jsonl').open('a') as f: f.write(json.dumps(event)+'\n')
                        if event['type'] in ('state','status','build_status'):
                            print(event,flush=True)
                        if event['type']=='build_status' and event['state']=='failed':
                            raise AssertionError(event)
                        if event['type']=='build_status' and event['state']=='succeeded':
                            if tapped: rebuilt=True
                            build_ok=True
                        if event['type']=='frame':
                            frames+=1; codec='jpeg'
                            (OUT/'latest.jpg').write_bytes(base64.b64decode(event['data']))
                    if frames>=15 and build_ok and not tapped:
                        await ws.send_json({'type':'input','input':{'kind':'tap','normX':0.5,'normY':0.5}})
                        # Let the actual input process finish, then export a
                        # screenshot for visual validation of the counter.
                        await asyncio.sleep(3)
                        data_dir=Path(os.environ.get('BOTFLOW_SIMULATOR_DATA_DIR', str(Path.home()/'Library/Application Support/BotflowCompanion/Simulators')))
                        marker=data_dir/sid/'device.json'
                        udid=json.loads(marker.read_text())['udid']
                        proc=await asyncio.create_subprocess_exec('xcrun','simctl','io',udid,'screenshot',str(OUT/'after-tap.png'),stdout=asyncio.subprocess.DEVNULL,stderr=asyncio.subprocess.DEVNULL)
                        await proc.wait()
                        tapped=True
                        async with client.post(f'{BASE}/sessions/{sid}/build',headers=headers,data=source('Rebuild works')) as response:
                            assert response.status==202,await response.text()
                    if rebuilt and frames>=30:
                        print(f'PASS: build + {codec} stream ({frames} frames) + input sent + rebuild',flush=True)
                        break
                else:
                    raise AssertionError('Timed out waiting for the real preview')
                ping_task.cancel()
        finally:
            if 'ping_task' in locals():
                ping_task.cancel()
            async with client.delete(f'{BASE}/sessions/{sid}',headers=headers) as response:
                assert response.status==204,await response.text()
            print('Session deleted.',flush=True)


if __name__ == '__main__':
    asyncio.run(main())
