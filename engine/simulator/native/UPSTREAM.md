The framebuffer helper is copied from AWKohler/simulator-stream,
commit 65aa5727a70eb4ebf6ef6e11a230e5d2ba456018:
packages/host-agent/native/framebuffer-capturer/main.mm

Source: https://github.com/AWKohler/simulator-stream/blob/65aa5727a70eb4ebf6ef6e11a230e5d2ba456018/packages/host-agent/native/framebuffer-capturer/main.mm

This helper uses private CoreSimulator APIs. The worker automatically falls
back to simctl screenshot capture if it fails or stops delivering frames.

orientation.m and notifypost.c are from the same revision's
packages/host-agent/native/orientation-shim and native/notifypost. They are
compiled with the user's selected simulator SDK and injected only into local
preview builds. framebuffer.mm now respects DEVELOPER_DIR for alternate Xcodes.
