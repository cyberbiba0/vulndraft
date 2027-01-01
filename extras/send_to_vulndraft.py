# Send to VulnDraft - Burp context-menu bridge (legacy Extender API / Jython)
# v1.3.1 - Jython-safe rewrite of v1.3 (concurrent.futures is Python-3-only):
#   * single-thread java.util.concurrent executor + awaitTermination on unload
#   * menu item hidden unless selectable HTTP messages exist (context guard)
#   * invocation captured at menu creation and passed as argument (no race)
#   * visible failure feedback via callbacks.issueAlert on error / non-200
#   * v1.2 unload hook retained: IExtensionStateListener (defensive import)
# Install: Burp > Extensions > Extensions settings > Python environment > jython jar
#          Burp > Extensions > Installed > + > Select files > this file > Load
# Usage:   run: python vulndraft.py --burp-listen
#          then right-click any request > Send to VulnDraft
import json
import threading
from functools import partial

from java.util.concurrent import Executors, TimeUnit
from java.lang import Runnable

from burp import IBurpExtender, IContextMenuFactory
from javax.swing import JMenuItem

try:
    from burp import IExtensionStateListener
except ImportError:
    IExtensionStateListener = None

LISTENER_HOST = "127.0.0.1"
LISTENER_PORT = 8787

if IExtensionStateListener is not None:
    class _UnloadMixin(IExtensionStateListener):
        pass
else:
    class _UnloadMixin(object):
        pass


class _SendTask(Runnable):
    def __init__(self, ext, msg):
        self._ext = ext
        self._msg = msg

    def run(self):
        self._ext._send_selected(self._msg)


class BurpExtender(IBurpExtender, IContextMenuFactory, _UnloadMixin):
    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()
        self._unload = threading.Event()
        self._pool = Executors.newSingleThreadExecutor()
        callbacks.setExtensionName("VulnDraft Bridge — AI-Assisted Bug Bounty Report Builder")
        callbacks.registerContextMenuFactory(self)
        if IExtensionStateListener is not None:
            callbacks.registerExtensionStateListener(self)
        self._service = self._helpers.buildHttpService(LISTENER_HOST, LISTENER_PORT, False)
        callbacks.printOutput("[VulnDraft Bridge] v1.3.1 loaded -> %s:%d (unload handler: %s)"
                              % (LISTENER_HOST, LISTENER_PORT,
                                 "on" if IExtensionStateListener is not None else "unavailable in this Burp build"))

    def createMenuItems(self, invocation):
        try:
            msgs = invocation.getSelectedMessages()
        except Exception:
            return []
        if not msgs or msgs[0].getRequest() is None:
            return []
        item = JMenuItem("Send to VulnDraft")
        item.addActionListener(partial(self.on_menu_click, invocation))
        return [item]

    def on_menu_click(self, invocation, event):
        try:
            msgs = invocation.getSelectedMessages()
        except Exception:
            msgs = None
        if not msgs or msgs[0].getRequest() is None:
            return
        if self._unload.is_set():
            return
        try:
            self._pool.execute(_SendTask(self, msgs[0]))
        except Exception as exc:
            self._callbacks.printError("[VulnDraft Bridge] submit failed: %s" % exc)

    def _send_selected(self, msg):
        try:
            if self._unload.is_set():
                return
            raw_req = self._helpers.bytesToString(msg.getRequest())
            raw_res = ""
            if msg.getResponse() is not None:
                raw_res = self._helpers.bytesToString(msg.getResponse())[:4000]
            url = str(self._helpers.analyzeRequest(msg).getUrl())
            payload = json.dumps({"url": url, "request": raw_req, "response": raw_res})
            head = ("POST / HTTP/1.1\r\n"
                    "Host: %s:%d\r\n"
                    "Content-Type: application/json\r\n"
                    "Content-Length: %d\r\n"
                    "Connection: close\r\n"
                    "\r\n" % (LISTENER_HOST, LISTENER_PORT, len(payload)))
            request_bytes = self._helpers.stringToBytes(head + payload)
            resp = self._callbacks.makeHttpRequest(self._service, request_bytes)
            status = 0
            if resp is not None and resp.getResponse() is not None:
                status = self._helpers.analyzeResponse(resp.getResponse()).getStatusCode()
            self._callbacks.printOutput("[VulnDraft Bridge] sent %d bytes, listener replied HTTP %s"
                                        % (len(payload), status))
            if status != 200:
                self._callbacks.issueAlert("VulnDraft Bridge: listener replied HTTP %s (expected 200). Is the CLI still running?" % status)
        except Exception as exc:
            self._callbacks.printError("[VulnDraft Bridge] send failed: %s" % exc)
            self._callbacks.issueAlert("VulnDraft Bridge: send failed. Start the companion CLI: python vulndraft.py --burp-listen")

    def extensionStateCleared(self):
        self._unload.set()
        try:
            self._pool.shutdown()
            self._pool.awaitTermination(5, TimeUnit.SECONDS)
        except Exception:
            pass
        self._callbacks.printOutput("[VulnDraft Bridge] unloaded cleanly.")