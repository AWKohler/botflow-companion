import asyncio
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch, AsyncMock

from aiohttp.test_utils import TestClient, TestServer
from simulator import worker, readiness


def archive(name='Sources/App.swift', kind=tarfile.REGTYPE, size=5):
    output = io.BytesIO()
    with tarfile.open(fileobj=output,mode='w:gz') as tar:
        entry = tarfile.TarInfo(name)
        entry.type, entry.size = kind, size if kind == tarfile.REGTYPE else 0
        entry.linkname = '/tmp/escape'
        tar.addfile(entry,io.BytesIO(b'hello') if kind == tarfile.REGTYPE else None)
    return output.getvalue()


class ArchiveTests(unittest.TestCase):
    def test_normal_source(self):
        with tempfile.TemporaryDirectory() as directory:
            worker.extract_source(archive(),Path(directory))
            self.assertEqual((Path(directory)/'Sources/App.swift').read_text(),'hello')

    def test_reject_unsafe_paths_and_links(self):
        for name, kind in [('../escape',tarfile.REGTYPE),('/tmp/escape',tarfile.REGTYPE),
                           ('safe/link',tarfile.SYMTYPE),('hard',tarfile.LNKTYPE),('device',tarfile.CHRTYPE)]:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                with self.assertRaises(ValueError):
                    worker.extract_source(archive(name,kind),Path(directory))

    def test_version_sort_is_numeric(self):
        self.assertGreater(readiness.version('18.10'),readiness.version('18.6'))

    def test_intel_is_explicitly_unsupported(self):
        with patch.object(readiness.platform,'system',return_value='Darwin'), patch.object(readiness.platform,'machine',return_value='x86_64'):
            report=readiness.inspect()
        self.assertFalse(report['ready'])
        self.assertEqual(report['checks'][0]['code'],'apple-silicon')

    def test_missing_xcode_and_missing_runtime_are_distinct(self):
        class Result:
            def __init__(self,stdout='',code=0): self.stdout,self.returncode=stdout,code
        with patch.object(readiness.platform,'system',return_value='Darwin'), patch.object(readiness.platform,'machine',return_value='arm64'), patch.object(readiness.platform,'mac_ver',return_value=('14.0', (), 'arm64')), patch.object(readiness,'environment',return_value={}):
            with patch.object(readiness,'command',return_value=Result('',1)):
                report=readiness.inspect()
                self.assertFalse(report['ready'])
                self.assertEqual(report['checks'][-1]['code'],'xcode')
            with patch.object(readiness,'command',side_effect=[Result('Xcode 16.4\nBuild version X'),Result(),Result('{"runtimes":[]}'),Result('{"devicetypes":[]}')]), patch.object(readiness,'tool',return_value='/tool'):
                report=readiness.inspect()
                failed=[c['code'] for c in report['checks'] if not c['ready']]
                self.assertEqual(failed,['runtime'])


class HTTPTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=patch.object(worker,'ROOT',Path(self.temp.name))
        self.root.start()
        self.client=TestClient(TestServer(worker.create_app()))
        await self.client.start_server()
        self.headers={'Host':f'127.0.0.1:{worker.PORT}','Origin':'https://botflow.io'}

    async def asyncTearDown(self):
        await self.client.close()
        self.root.stop()
        self.temp.cleanup()

    async def connect(self):
        result=await self.client.post('/connect',headers=self.headers)
        self.assertEqual(result.status,200)
        return (await result.json())['token']

    async def test_rejects_foreign_origins_and_dns_rebinding(self):
        for headers in [{**self.headers,'Origin':'https://evil.example'},
                        {**self.headers,'Host':'evil.example'},
                        {'Host':self.headers['Host']}]:
            result=await self.client.post('/connect',headers=headers)
            self.assertEqual(result.status,403)

    async def test_cors_preflight_and_token_required(self):
        result=await self.client.options('/sessions',headers=self.headers)
        self.assertEqual(result.status,204)
        self.assertEqual(result.headers['Access-Control-Allow-Origin'],'https://botflow.io')
        result=await self.client.post('/sessions',headers=self.headers,json={'projectId':'p'})
        self.assertEqual(result.status,401)

    async def test_browser_cannot_access_another_connections_session(self):
        first,second=await self.connect(),await self.connect()
        with patch.object(readiness,'inspect',return_value={'ready':True}),patch.object(readiness,'environment',return_value={}):
            response=await self.client.post('/sessions',headers={**self.headers,'Authorization':f'Bearer {first}'},json={'projectId':'p'})
            self.assertEqual(response.status,200)
            sid=(await response.json())['sessionId']
        response=await self.client.delete(f'/sessions/{sid}',headers={**self.headers,'Authorization':f'Bearer {second}'})
        self.assertEqual(response.status,404)
        response=await self.client.delete(f'/sessions/{sid}',headers={**self.headers,'Authorization':f'Bearer {first}'})
        self.assertEqual(response.status,204)

    async def test_preflight_blocks_creation_with_actionable_checks(self):
        token=await self.connect()
        with patch.object(readiness,'inspect',return_value={'ready':False,'checks':[{'code':'runtime','ready':False}]}):
            response=await self.client.post('/sessions',headers={**self.headers,'Authorization':f'Bearer {token}'},json={'projectId':'p'})
        self.assertEqual(response.status,409)
        self.assertEqual((await response.json())['checks'][0]['code'],'runtime')

    async def test_native_capture_failure_falls_back_to_jpeg(self):
        from PIL import Image
        session=worker.Session(('https://botflow.io','test'),{'projectId':'p','codec':'h264'}, {})
        session.udid='test-only'
        events=[]
        async def run(*args,**kwargs):
            Image.new('RGB',(120,240),'blue').save(session.directory/'frame.jpg')
            return b''
        async def emit(event,remember=False):
            events.append(event)
            if event['type']=='frame': session.closing=True
        with patch.object(session,'capture_h264',side_effect=RuntimeError('unsupported Xcode selector')),patch.object(session,'run',side_effect=run),patch.object(session,'emit',side_effect=emit):
            await session.capture()
        self.assertTrue(any(e['type']=='frame' and e['data'] for e in events))
        self.assertTrue(any(e['type']=='status' and 'compatibility' in e['message'] for e in events))
        session.closing=False
        session.udid=None
        await session.stop()

    async def test_concurrent_stop_waits_for_cleanup_even_when_request_cancels(self):
        session=worker.Session(('https://botflow.io','test'),{'projectId':'p'}, {})
        started,finish=asyncio.Event(),asyncio.Event()
        original=session._stop
        async def slow_stop():
            started.set()
            await finish.wait()
            await original()
        with patch.object(session,'_stop',side_effect=slow_stop) as cleanup:
            request=asyncio.create_task(session.stop())
            await started.wait()
            request.cancel()
            with self.assertRaises(asyncio.CancelledError): await request
            shutdown=asyncio.create_task(session.stop())
            await asyncio.sleep(0)
            self.assertFalse(shutdown.done())
            finish.set()
            await shutdown
            self.assertEqual(cleanup.call_count,1)
            self.assertFalse(session.directory.exists())


if __name__ == '__main__':
    unittest.main()
