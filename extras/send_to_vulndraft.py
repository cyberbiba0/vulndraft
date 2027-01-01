# Send to VulnDraft - Burp context-menu bridge (legacy Extender API / Jython)
# v1.2 - criterion 06 done the legacy-correct way:
#   * unload hook via IExtensionStateListener / registerExtensionStateListener
#     (legacy family name; extensionStateCleared() is its callback)
#   * defensive import kept: loads even if a future build trims it
#   * v1.1.2 gains preserved: daemon-thread send (05), Burp core networking (07),
#     serialize-only untrusted bytes (03), single stringToBytes conversion
# Install: Burp > Extensions > Extensions settings > Python environment > jython jar
#          Burp > Extensions > Installed > + > Select files > this file > Load
# Usage:   run: python vulndraft.py --burp-listen
#          then right-click any request > Send to VulnDraft
import json
import threading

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


class BurpExtender(IBurpExtender, IContextMenuFactory, _UnloadMixin):
    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()
        self._unload = threading.Event()
        callbacks.setExtensionName("VulnDraft Bridge")
        callbacks.registerContextMenuFactory(self)
        if IExtensionStateListener is not None:
            callbacks.registerExtensionStateListener(self)
        self._service = self._helpers.buildHttpService(LISTENER_HOST, LISTENER_PORT, False)
        callbacks.printOutput("[VulnDraft Bridge] v1.2 loaded -> %s:%d (unload handler: %s)"
                              % (LISTENER_HOST, LISTENER_PORT,
                                 "on" if IExtensionStateListener is not None else "unavailable in this Burp build"))

    def createMenuItems(self, invocation):
        self._invocation = invocation
        return [JMenuItem("Send to VulnDraft", actionPerformed=self.on_menu_click)]

    def on_menu_click(self, event):
        worker = threading.Thread(target=self._send_selected)
        worker.setDaemon(True)
        worker.start()

    def _send_selected(self):
        try:
            if self._unload.is_set():
                return
            messages = self._invocation.getSelectedMessages()
            if not messages:
                return
            msg = messages[0]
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
        except Exception as exc:
            self._callbacks.printError("[VulnDraft Bridge] send failed: %s" % exc)

    def extensionStateCleared(self):
        self._unload.set()
        self._callbacks.printOutput("[VulnDraft Bridge] unloaded cleanly.")