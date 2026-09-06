"""Loopback-only build/stream worker using simulator-stream's wire protocol.

The browser carries authorized source bytes from Botflow to this Mac. No cloud
fleet credentials, Apple signing credentials, or inbound network ports needed.
"""
import asyncio
import base64
from collections import deque
import contextlib
import io
import json
import logging
import math
import os
from pathlib import Path, PurePosixPath
import plistlib
import re
import secrets
import shutil
import signal
import struct
import sys
import tarfile
import tempfile
import time
import uuid

from aiohttp import web, WSMsgType
from . import readiness

PORT = int(os.environ.get('BOTFLOW_SIMULATOR_PORT', '17322'))
ROOT = Path(os.environ.get('BOTFLOW_SIMULATOR_DATA_DIR', str(Path.home() / 'Library/Application Support/BotflowCompanion/Simulators')))
MAX_UPLOAD = 100 * 1024 * 1024
ALLOWED_ORIGINS = {'https://botflow.io', 'https://www.botflow.io'}
# Development origins must be explicitly configured. No arbitrary localhost or
# preview-domain wildcard gets permission to execute builds on the user's Mac.
ALLOWED_ORIGINS.update(o.strip() for o in os.environ.get('BOTFLOW_SIMULATOR_ORIGINS', '').split(',') if o.strip())


def extract_source(payload, destination):
    """Reject traversal, links, devices, archive bombs, and excessive files."""
    with tarfile.open(fileobj=io.BytesIO(payload), mode='r:gz') as archive:
        total = 0
        members = []
        for entry in archive:
            parts = PurePosixPath(entry.name).parts
            if PurePosixPath(entry.name).is_absolute() or '..' in parts or '\\' in entry.name:
                raise ValueError('Project archive contains an unsafe path.')
            if not (entry.isfile() or entry.isdir()):
                raise ValueError('Project archive must contain only regular files and directories.')
            total += entry.size
            if total > 500 * 1024 * 1024 or len(members) >= 30000:
                raise ValueError('Project archive is too large after extraction.')
            if parts and '.git' not in parts:
                members.append(entry)
        for entry in members:
            target = destination / entry.name
            if entry.isdir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                with archive.extractfile(entry) as src, target.open('wb') as dst:
                    shutil.copyfileobj(src, dst)
                target.chmod(0o700 if entry.mode & 0o111 else 0o600)


async def terminate(proc):
    if proc and proc.returncode is None:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(proc.pid, signal.SIGTERM)
        try:
            await asyncio.wait_for(proc.wait(), 4)
        except asyncio.TimeoutError:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(proc.pid, signal.SIGKILL)
            await proc.wait()


class Session:
    def __init__(self, owner, body, env):
        self.id = str(uuid.uuid4())
        self.owner = owner
        self.token = secrets.token_urlsafe(32)
        self.project = body['projectId']
        self.family = 'iPad' if body.get('deviceModel') == 'iPad-Pro' else 'iPhone'
        self.codec = body.get('codec', 'jpeg')
        self.env = env
        self.directory = ROOT / self.id
        self.directory.mkdir(parents=True, mode=0o700)
        # Unix domain socket paths are limited to 104 bytes on macOS.
        self.socket_dir = Path(tempfile.mkdtemp(prefix='bf-sim-', dir='/tmp'))
        self.socket_path = self.socket_dir / 'idb.sock'
        self.udid = None
        self.device_name = None
        self.sockets = set()
        self.state = 'starting'
        self.reason = None
        self.events = deque(maxlen=400)
        self.config = None
        self.calibration = None
        self.last_seen = time.monotonic()
        self.build_task = None
        self.capture_task = None
        self.processes = set()
        self.idb_process = None
        self.closing = False
        self.stop_task = None
        self.build_lock = asyncio.Lock()
        self.input_lock = asyncio.Lock()
        self.logical = (393, 852)
        self.orientation = 'portrait'
        self.desired_orientation = body.get('orientation', 'portrait')
        self.runtime_version = None
        self.orientation_helper = None

    async def spawn(self, args, **kwargs):
        proc = await asyncio.create_subprocess_exec(*args, env=self.env,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            start_new_session=True, **kwargs)
        self.processes.add(proc)
        return proc

    async def run(self, args, timeout=60, cwd=None):
        proc = await self.spawn(args, cwd=cwd)
        try:
            out, err = await asyncio.wait_for(proc.communicate(), timeout)
            if proc.returncode:
                raise RuntimeError(err.decode(errors='replace')[-1500:] or out.decode(errors='replace')[-1500:] or f'{args[0]} failed')
            return out
        finally:
            await terminate(proc)
            self.processes.discard(proc)

    async def emit(self, message, remember=False):
        if remember:
            self.events.append(message)
        for ws in list(self.sockets):
            try:
                await asyncio.wait_for(ws.send_json(message), 2)
            except (ConnectionError, asyncio.TimeoutError, RuntimeError):
                self.sockets.discard(ws)
                await ws.close()

    async def state_changed(self, state, reason=None):
        self.state, self.reason = state, reason
        await self.emit(dict(type='state', state=state, reason=reason))

    def safe_message(self, message):
        return str(message).replace(str(self.directory), 'project').replace(str(Path.home()), '~')[-2000:]

    async def build(self, payload):
        async with self.build_lock:
            self.events.clear()
            await self.state_changed('building')
            await self.emit(dict(type='build_status', state='started'), True)
            started = time.monotonic()
            try:
                staging = self.directory / 'incoming'
                shutil.rmtree(staging, ignore_errors=True)
                staging.mkdir()
                # Extraction stays in this task so cancellation cannot race a
                # background thread still writing after session cleanup.
                extract_source(payload, staging)
                source = self.directory / 'source'
                shutil.rmtree(source, ignore_errors=True)
                staging.rename(source)
                if (source / 'project.yml').exists():
                    await self.run([readiness.tool('xcodegen'), 'generate'], cwd=source)
                projects = list(source.glob('*.xcworkspace')) or list(source.glob('*.xcodeproj'))
                if len(projects) != 1:
                    raise ValueError('Expected one .xcodeproj or .xcworkspace at the project root.')
                project = projects[0]
                selector = '-workspace' if project.suffix == '.xcworkspace' else '-project'
                listing = json.loads(await self.run(['xcodebuild', selector, str(project), '-list', '-json'], timeout=180, cwd=source))
                schemes = next(iter(listing.values())).get('schemes', [])
                scheme = project.stem if project.stem in schemes else (schemes[0] if len(schemes) == 1 else None)
                if not scheme:
                    raise ValueError('Select a single application scheme in the project before starting preview.')
                settings = json.loads(await self.run(['xcodebuild', selector, str(project), '-scheme', scheme,
                                                     '-sdk', 'iphonesimulator', '-showBuildSettings', '-json'], timeout=180,cwd=source))
                app_settings = [s['buildSettings'] for s in settings if s.get('buildSettings',{}).get('PRODUCT_TYPE') == 'com.apple.product-type.application']
                if app_settings:
                    minimum = app_settings[0].get('IPHONEOS_DEPLOYMENT_TARGET','0')
                    sdk = (await self.run(['xcrun','--sdk','iphonesimulator','--show-sdk-version'])).decode().strip()
                    if readiness.version(minimum) > readiness.version(sdk):
                        raise RuntimeError(f'This project requires iOS {minimum}, but this Xcode includes the iOS {sdk} SDK. Install an Xcode version supporting iOS {minimum} and its simulator runtime. Check Apple’s Xcode system requirements for the required macOS version.')
                if not self.udid:
                    await self.create_device()
                if app_settings and readiness.version(minimum) > readiness.version(self.runtime_version):
                    raise RuntimeError(f'This project requires iOS {minimum}; the newest installed simulator is iOS {self.runtime_version}. Download a compatible runtime in Xcode Settings → Components or Platforms.')
                args = ['xcodebuild', selector, str(project), '-scheme', scheme,
                        '-configuration', 'Debug', '-sdk', 'iphonesimulator',
                        '-destination', f'id={self.udid}', '-derivedDataPath', str(self.directory / 'build'),
                        'ARCHS=arm64', 'ONLY_ACTIVE_ARCH=YES', 'CODE_SIGNING_ALLOWED=NO',
                        'CODE_SIGNING_REQUIRED=NO', 'CODE_SIGN_IDENTITY=',
                        'ENABLE_DEBUG_DYLIB=NO', 'ENABLE_PREVIEWS=NO',
                        'INFOPLIST_KEY_UIRequiresFullScreen=YES',
                        'INFOPLIST_KEY_UISupportedInterfaceOrientations_iPhone=UIInterfaceOrientationPortrait UIInterfaceOrientationLandscapeLeft UIInterfaceOrientationLandscapeRight',
                        'INFOPLIST_KEY_UISupportedInterfaceOrientations_iPad=UIInterfaceOrientationPortrait UIInterfaceOrientationLandscapeLeft UIInterfaceOrientationLandscapeRight', 'build']
                proc = await self.spawn(args, cwd=source)
                diagnostics = []

                async def read(stream, name):
                    while line := await stream.readline():
                        line = self.safe_message(line.decode(errors='replace').rstrip())
                        await self.emit(dict(type='build_log', line=line, stream=name), True)
                        match = re.search(r'(?:project/source/)?([^\s:]+):(\d+):(\d+): (error|warning): (.*)', line)
                        if match:
                            file, row, column, severity, message = match.groups()
                            diagnostic = dict(severity=severity, file=file, line=int(row), column=int(column), message=message, snippet=None)
                            diagnostics.append(diagnostic)
                            await self.emit(dict(type='build_diagnostics', diagnostics=[diagnostic], final=False), True)
                try:
                    await asyncio.wait_for(asyncio.gather(read(proc.stdout, 'stdout'), read(proc.stderr, 'stderr'), proc.wait()), 900)
                finally:
                    await terminate(proc)
                    self.processes.discard(proc)
                await self.emit(dict(type='build_diagnostics', diagnostics=diagnostics[-100:], final=True), True)
                if proc.returncode:
                    raise RuntimeError('The project did not build with this Xcode. Check the build issues. If an SDK, Swift version, or simulator destination is unavailable, install a compatible Xcode/runtime; ordinary code errors do not require updating Xcode.')
                apps = list((self.directory / 'build/Build/Products/Debug-iphonesimulator').glob('*.app'))
                if len(apps) != 1:
                    raise RuntimeError('The build did not produce one simulator application.')
                bundle = plistlib.loads((apps[0] / 'Info.plist').read_bytes())['CFBundleIdentifier']
                await self.state_changed('starting')
                await self.run(['xcrun', 'simctl', 'install', self.udid, str(apps[0])], timeout=120)
                with contextlib.suppress(RuntimeError):
                    await self.run(['xcrun', 'simctl', 'terminate', self.udid, bundle])
                await self.prepare_orientation()
                launch = ['xcrun', 'simctl', 'launch', self.udid, bundle]
                if self.orientation_helper:
                    launch = ['env', f'SIMCTL_CHILD_DYLD_INSERT_LIBRARIES={self.orientation_helper}', *launch]
                await self.run(launch)
                if self.desired_orientation == 'landscape':
                    await asyncio.sleep(1)
                    await self.rotate('landscape')
                await self.emit(dict(type='build_status', state='succeeded', bundleId=bundle, durationMs=int((time.monotonic()-started)*1000)), True)
                if not self.capture_task or self.capture_task.done():
                    self.capture_task = asyncio.create_task(self.capture())
                else:
                    await self.state_changed('streaming')
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                message = self.safe_message(exc)
                await self.emit(dict(type='build_status', state='failed', message=message), True)
                await self.state_changed('error', message)

    async def create_device(self):
        await self.emit(dict(type='status', message='Preparing a private Botflow simulator on your Mac…'))
        runtimes = json.loads(await self.run(['xcrun', 'simctl', 'list', 'runtimes', '--json']))['runtimes']
        runtimes = sorted((r for r in runtimes if r.get('isAvailable') and '.iOS-' in r['identifier']), key=lambda r: readiness.version(r['version']), reverse=True)
        types = json.loads(await self.run(['xcrun', 'simctl', 'list', 'devicetypes', '--json']))['devicetypes']
        types = [d for d in types if d.get('productFamily') == self.family and d['name'].startswith(self.family)]
        # Try actual runtime/device pairs; Xcode can list types that its installed
        # runtime cannot boot. Never assume iPhone 16/17 exists on an older Xcode.
        for runtime in runtimes:
            for device in types:
                try:
                    name = f'Botflow-{self.id[:8]}'
                    self.udid = (await self.run(['xcrun', 'simctl', 'create', name, device['identifier'], runtime['identifier']])).decode().strip()
                    self.device_name = device['name']
                    self.runtime_version = runtime['version']
                    break
                except RuntimeError:
                    continue
            if self.udid:
                break
        if not self.udid:
            raise RuntimeError(f'No compatible {self.family} simulator is available. Install an iOS runtime in Xcode Settings.')
        # Persist only IDs created by this service, for cleanup after a crash.
        (self.directory / 'device.json').write_text(json.dumps({'udid': self.udid}))
        await self.run(['xcrun', 'simctl', 'boot', self.udid])
        await self.run(['xcrun', 'simctl', 'bootstatus', self.udid, '-b'], timeout=240)
        self.idb_process = await self.spawn([readiness.tool('idb_companion'), '--udid', self.udid,
                                            '--grpc-domain-sock', str(self.socket_path)])
        # idb is long-lived; drain both pipes so logs cannot stall it.
        asyncio.create_task(self.idb_process.communicate())
        for _ in range(100):
            if self.socket_path.exists():
                break
            if self.idb_process.returncode is not None:
                raise RuntimeError('Simulator controls are incompatible with this Xcode. Update idb-companion, then retry.')
            await asyncio.sleep(.1)
        else:
            raise RuntimeError('Simulator controls did not start. Update idb-companion, then retry.')
        await self.emit(dict(type='status', message=f'Running on your Mac · {self.device_name} · {runtime["name"]}'), True)

    async def prepare_orientation(self):
        if readiness.version(self.runtime_version) < (16,):
            return
        native = Path(__file__).parent / 'native'
        sdk = (await self.run(['xcrun','--sdk','iphonesimulator','--show-sdk-path'])).decode().strip()
        dylib = self.directory / 'orientation.dylib'
        notify = self.directory / 'notifypost'
        if not dylib.exists():
            flags = ['xcrun','clang','-target','arm64-apple-ios16.0-simulator','-isysroot',sdk]
            await self.run([*flags,'-dynamiclib','-fobjc-arc',str(native/'orientation.m'),'-framework','UIKit','-framework','Foundation','-o',str(dylib)])
            await self.run([*flags,str(native/'notifypost.c'),'-o',str(notify)])
            await self.run(['codesign','--force','--sign','-',str(dylib)])
            await self.run(['codesign','--force','--sign','-',str(notify)])
        self.orientation_helper = dylib

    async def rotate(self, orientation):
        if orientation not in ('portrait','landscape'):
            return
        if not self.orientation_helper:
            await self.emit(dict(type='status',message='Rotation requires an iOS 16 or newer simulator runtime.'))
            await self.emit(dict(type='orientation',orientation=self.orientation))
            return
        await self.run(['xcrun','simctl','spawn',self.udid,str(self.directory/'notifypost'),f'io.botflow.orient.{orientation}'])
        self.orientation = self.desired_orientation = orientation
        await self.emit(dict(type='orientation',orientation=orientation))

    async def geometry(self, width, height):
        # simctl screenshots are physical pixels. Read the device profile's
        # scale rather than assuming all iPhones are @3x (SE devices are @2x).
        scale = 2 if self.family == 'iPad' or 'SE' in (self.device_name or '') else 3
        self.logical = (width / scale, height / scale)
        self.calibration = dict(type='calibration', windowInfo=dict(id=0,x=0,y=0,w=width,h=height,scale=1),
                                screenRect=dict(left=0,top=0,right=width,bottom=height),
                                deviceLogical=dict(w=self.logical[0],h=self.logical[1]))
        await self.emit(self.calibration)
        await self.emit(dict(type='orientation', orientation=self.orientation))

    async def capture(self):
        try:
            if self.codec == 'h264':
                try:
                    await self.capture_h264()
                    return
                except Exception as exc:
                    await self.emit(dict(type='status', message='Using compatibility video capture on this Xcode. ' + self.safe_message(exc)), True)
            self.config = None
            from PIL import Image
            while not self.closing:
                shot = self.directory / 'frame.jpg'
                await self.run(['xcrun', 'simctl', 'io', self.udid, 'screenshot', '--type=jpeg', str(shot)], timeout=30)
                data = shot.read_bytes()
                with Image.open(io.BytesIO(data)) as img:
                    width, height = img.size
                if not self.calibration or self.calibration['windowInfo']['w'] != width or self.calibration['windowInfo']['h'] != height:
                    await self.geometry(width, height)
                if self.state == 'starting':
                    await self.state_changed('streaming')
                await self.emit(dict(type='frame', data=base64.b64encode(data).decode()))
                await asyncio.sleep(.08)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            await self.state_changed('error', self.safe_message(exc))

    async def capture_h264(self):
        binary = readiness.TOOLS / 'framebuffer-capturer'
        if not binary.exists():
            # Development builds only. Release packaging compiles and signs it.
            binary = ROOT / 'framebuffer-capturer'
            source = Path(__file__).parent / 'native/framebuffer.mm'
            if not binary.exists() or binary.stat().st_mtime < source.stat().st_mtime:
                frameworks = ['Foundation','CoreMedia','CoreVideo','VideoToolbox','IOSurface','CoreImage','ImageIO','CoreGraphics','UniformTypeIdentifiers']
                await self.run(['xcrun','clang++','-std=c++17','-fobjc-arc',str(source),'-o',str(binary)] + [a for f in frameworks for a in ['-framework',f]], timeout=120)
        proc = await self.spawn([str(binary), '--udid', self.udid, '--fps', '30', '--bitrate', '4000000', '--keyframe-interval', '30'])
        drain = asyncio.create_task(proc.stderr.read())
        try:
            while not self.closing:
                length = struct.unpack('>I', await asyncio.wait_for(proc.stdout.readexactly(4), 20))[0]
                if length > 64 * 1024 * 1024:
                    raise RuntimeError('Invalid capture record')
                record = json.loads(await asyncio.wait_for(proc.stdout.readexactly(length), 20))
                if record['type'] == 'error':
                    raise RuntimeError(record['message'])
                if record['type'] == 'config':
                    self.config = {**record, 'type': 'video_config'}
                    await self.geometry(record['width'], record['height'])
                    await self.emit(self.config)
                elif record['type'] == 'chunk':
                    if self.state == 'starting':
                        await self.state_changed('streaming')
                    packet = struct.pack('>BBQ', 1, int(record.get('keyframe', False)), int(record['timestampMs'])) + base64.b64decode(record['data'])
                    for ws in list(self.sockets):
                        try:
                            await asyncio.wait_for(ws.send_bytes(packet), 2)
                        except (ConnectionError, asyncio.TimeoutError, RuntimeError):
                            self.sockets.discard(ws)
                            await ws.close()
        finally:
            await terminate(proc)
            self.processes.discard(proc)
            await drain

    async def input(self, data):
        async with self.input_lock:
            def point(x, y):
                vals = (float(data[x]), float(data[y]))
                if not all(math.isfinite(v) for v in vals):
                    raise ValueError('Invalid coordinates')
                return [str(round(max(0,min(1,v))*size)) for v, size in zip(vals, self.logical)]
            kind = data.get('kind')
            if kind == 'tap':
                args = ['tap', *point('normX','normY')]
            elif kind == 'swipe':
                args = ['swipe', *point('startX','startY'), *point('endX','endY')]
            elif kind == 'scroll':
                x, y = map(float, point('normX','normY'))
                dx, dy = [max(-300,min(300,float(data.get(k,0)))) for k in ('deltaX','deltaY')]
                args = ['swipe',str(x),str(y),str(max(0,min(self.logical[0],x-dx))),str(max(0,min(self.logical[1],y-dy)))]
            elif kind == 'text':
                args = ['text', str(data.get('text',''))[:1000]]
            elif kind == 'key':
                key = {'Enter':40,'Escape':41,'Backspace':42,'Tab':43,'ArrowRight':79,'ArrowLeft':80,'ArrowDown':81,'ArrowUp':82,'Delete':76}.get(data.get('key'))
                if not key:
                    return
                args = ['key', str(key)]
            else:
                return
            # Use the bundled library directly: spawning a PyInstaller onefile
            # executable per tap would unpack the whole engine on every input.
            from idb.grpc.client import Client
            from idb.common.types import DomainSocketAddress
            async def inject():
                async with Client.build(DomainSocketAddress(path=str(self.socket_path)),
                                        logging.getLogger('botflow.input'), exchange_metadata=False) as client:
                    if args[0] == 'tap':
                        await client.tap(float(args[1]),float(args[2]))
                    elif args[0] == 'swipe':
                        await client.swipe(tuple(int(float(v)) for v in args[1:3]),
                                           tuple(int(float(v)) for v in args[3:5]))
                    elif args[0] == 'text':
                        await client.text(args[1])
                    elif args[0] == 'key':
                        await client.key(int(args[1]))
            await asyncio.wait_for(inject(), 10)

    async def stop(self):
        # A browser DELETE and app shutdown may arrive together. Both must
        # await the same cleanup, even if the HTTP request is cancelled.
        if self.stop_task is None:
            self.stop_task = asyncio.create_task(self._stop())
        await asyncio.shield(self.stop_task)

    async def _stop(self):
        self.closing = True
        for task in (self.build_task, self.capture_task):
            if task:
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await task
        await asyncio.gather(*(terminate(p) for p in list(self.processes)))
        shutil.rmtree(self.socket_dir, ignore_errors=True)
        await self.state_changed('ended')
        for ws in list(self.sockets):
            await ws.close()
        if self.udid:
            with contextlib.suppress(Exception):
                await self.run(['xcrun','simctl','shutdown',self.udid], timeout=30)
            try:
                await self.run(['xcrun','simctl','delete',self.udid], timeout=30)
            except Exception:
                return  # Keep the ownership marker for cleanup at next startup.
        shutil.rmtree(self.directory, ignore_errors=True)


def create_app():
    sessions = {}
    connections = {}

    @web.middleware
    async def security(request, handler):
        origin = request.headers.get('Origin', '')
        if request.host not in {f'127.0.0.1:{PORT}', f'localhost:{PORT}'} or origin not in ALLOWED_ORIGINS:
            return web.json_response({'error':'This website cannot access Botflow simulators.'}, status=403)
        headers = {'Access-Control-Allow-Origin':origin, 'Vary':'Origin',
                   'Access-Control-Allow-Methods':'GET, POST, DELETE, OPTIONS',
                   'Access-Control-Allow-Headers':'Content-Type, Authorization',
                   'Access-Control-Allow-Private-Network':'true', 'Cache-Control':'no-store'}
        if request.method == 'OPTIONS':
            return web.Response(status=204, headers=headers)
        public = request.path in ('/health','/connect')
        if not public:
            token = request.headers.get('Authorization','').removeprefix('Bearer ')
            if request.path.endswith('/stream'):
                session = sessions.get(request.match_info.get('id'))
                if not session or not secrets.compare_digest(request.query.get('token',''),session.token) or session.owner[0] != origin:
                    return web.json_response({'error':'Invalid stream token.'},status=401,headers=headers)
                request['owner'] = session.owner
            else:
                entry = connections.get(token)
                if not entry or entry[0] != origin or time.monotonic()-entry[1] > 43200:
                    return web.json_response({'error':'Reconnect to Botflow Companion.'},status=401,headers=headers)
                request['owner'] = (origin,token)
        try:
            response = await handler(request)
        except web.HTTPException as exc:
            response = web.json_response({'error':exc.reason},status=exc.status)
        except (ValueError, KeyError, TypeError) as exc:
            response = web.json_response({'error':str(exc)[:300]},status=400)
        except Exception as exc:
            print(f'[simulator] {exc}',file=sys.stderr)
            response = web.json_response({'error':'Local simulator request failed. Check Companion logs.'},status=500)
        if not response.prepared:
            response.headers.update(headers)
        return response

    async def health(request):
        return web.json_response(await asyncio.to_thread(readiness.inspect))

    async def connect(request):
        now = time.monotonic()
        for token, (_, created) in list(connections.items()):
            if now-created > 43200:
                del connections[token]
        if len(connections) >= 100:
            raise web.HTTPTooManyRequests(reason='Too many browser connections. Restart Companion.')
        token = secrets.token_urlsafe(32)
        connections[token] = (request.headers['Origin'],now)
        return web.json_response({'token':token,'protocolVersion':1})

    async def create(request):
        if len(sessions) >= 2:
            raise web.HTTPConflict(reason='Two local previews are already open. Stop one before starting another.')
        body = await request.json()
        if not isinstance(body.get('projectId'),str) or not 1 <= len(body['projectId']) <= 128:
            raise ValueError('projectId is required')
        report = await asyncio.to_thread(readiness.inspect)
        if not report['ready']:
            return web.json_response({'error':'Complete local simulator setup.', 'checks':report['checks']},status=409)
        env = await asyncio.to_thread(readiness.environment)
        # Re-check after preflight awaits; concurrent browser requests may have
        # filled the slots in the meantime. There are no awaits until insertion.
        if len(sessions) >= 2:
            raise web.HTTPConflict(reason='Two local previews are already open. Stop one before starting another.')
        session = Session(request['owner'],body,env)
        sessions[session.id] = session
        return web.json_response({'sessionId':session.id,'wsUrl':f'ws://127.0.0.1:{PORT}/sessions/{session.id}/stream?token={session.token}', 'capabilities':{'camera':False}})

    def owned(request):
        session = sessions.get(request.match_info['id'])
        if not session or session.owner != request['owner']:
            raise web.HTTPNotFound(reason='Local preview session not found.')
        session.last_seen = time.monotonic()
        return session

    async def upload(request):
        session = owned(request)
        if session.build_task and not session.build_task.done():
            raise web.HTTPConflict(reason='A build is already running. Wait for it to finish.')
        payload = await request.read()
        session.build_task = asyncio.create_task(session.build(payload))
        return web.json_response({'ok':True},status=202)

    async def delete(request):
        session = owned(request)
        await session.stop()
        sessions.pop(session.id,None)
        return web.Response(status=204)

    async def stream(request):
        session = owned(request)
        ws = web.WebSocketResponse(heartbeat=20,max_msg_size=65536)
        await ws.prepare(request)
        # Replay before subscribing: the current build result cannot be lost
        # just because compilation finished before the browser opened its WS.
        for event in list(session.events):
            await ws.send_json(event)
        if session.calibration:
            await ws.send_json(session.calibration)
        if session.config:
            await ws.send_json(session.config)
        await ws.send_json(dict(type='orientation',orientation=session.orientation))
        await ws.send_json(dict(type='state',state=session.state,reason=session.reason))
        session.sockets.add(ws)
        try:
            async for message in ws:
                session.last_seen = time.monotonic()
                if message.type != WSMsgType.TEXT:
                    continue
                try:
                    data = json.loads(message.data)
                    if data.get('type') == 'ping':
                        await ws.send_json({'type':'pong'})
                    elif data.get('type') == 'input' and session.state == 'streaming':
                        await session.input(data['input'])
                    elif data.get('type') == 'set_orientation':
                        await session.rotate(data.get('orientation'))
                except Exception as exc:
                    await ws.send_json(dict(type='status',message=session.safe_message(exc)))
        finally:
            session.sockets.discard(ws)
        return ws

    async def housekeeping(app):
        ROOT.mkdir(parents=True,exist_ok=True,mode=0o700)
        import fcntl
        lock = (ROOT / '.worker.lock').open('a')
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            lock.close()
            raise RuntimeError('Another simulator worker already owns this data directory.')
        # Cleanup only simulator IDs with our ownership marker, never a user's
        # existing devices. Directory names must also be our UUID format.
        for marker in ROOT.glob('????????-????-????-????-????????????/device.json'):
            try:
                udid = json.loads(marker.read_text())['udid']
                env = await asyncio.to_thread(readiness.environment)
                await asyncio.to_thread(readiness.command,['xcrun','simctl','shutdown',udid],env)
                result = await asyncio.to_thread(readiness.command,['xcrun','simctl','delete',udid],env)
                if result.returncode == 0:
                    shutil.rmtree(marker.parent)
            except Exception as exc:
                print(f'[simulator] Orphan cleanup: {exc}',file=sys.stderr)

        async def reap():
            while True:
                await asyncio.sleep(10)
                for sid, session in list(sessions.items()):
                    if time.monotonic()-session.last_seen > 180:
                        await session.stop()
                        sessions.pop(sid,None)
                # The parent may be killed without executing atexit. Shut down
                # all our resources if the engine process disappears.
                if len(sys.argv) > 2:
                    try:
                        os.kill(int(sys.argv[2]),0)
                    except ProcessLookupError:
                        os.kill(os.getpid(),signal.SIGTERM)
        task = asyncio.create_task(reap())
        yield
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task
        await asyncio.gather(*(s.stop() for s in list(sessions.values())))
        lock.close()

    app = web.Application(middlewares=[security],client_max_size=MAX_UPLOAD)
    app.add_routes([web.get('/health',health),web.post('/connect',connect),
                    web.post('/sessions',create),web.post('/sessions/{id}/build',upload),
                    web.delete('/sessions/{id}',delete),web.get('/sessions/{id}/stream',stream),
                    web.options('/{path:.*}',health)])
    app.cleanup_ctx.append(housekeeping)
    return app


def main():
    web.run_app(create_app(),host='127.0.0.1',port=PORT,access_log=None)
