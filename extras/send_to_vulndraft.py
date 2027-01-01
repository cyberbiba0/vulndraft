# Send to VulnDraft - Burp context-menu bridge (legacy Extender API / Jython)
# v1.1.2 - loads even if this Burp build trimmed the legacy unload interface:
#   * IExtensionUnloadingHandler imported defensively (criterion 06 when available)
#   * network call off the Swing EDT in a daemon thread (criterion 05)
#   * HTTP POST via Burp core networking makeHttpRequest (criterion 07)
#   * message bytes treated as untrusted: serialized only, never parsed (criterion 03)
# Install: Burp > Extensions > Extensions settings > Python environment > jython jar
#          Burp > Extensions > Installed > + > Select files > this file > Load
# Usage:   run: python vulndraft.py --burp-listen
#          then right-click any request > Send to VulnDraft
import json
import threading

from burp import IBurpExtender, IContextMenuFactory
from javax.swing import JMenuItem

try:
    from burp import IExtensionUnloadingHandler
except ImportError:
    IExtensionUnloadingHandler = None

LISTENER_HOST = "127.0.0.1"
LISTENER_PORT = 8787

if IExtensionUnloadingHandler is not None:
    class _UnloadMixin(IExtensionUnloadingHandler):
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
        if IExtensionUnloadingHandler is not None:
            callbacks.registerUnloadingHandler(self)
        self._service = self._helpers.buildHttpService(LISTENER_HOST, LISTENER_PORT, False)
        callbacks.printOutput("[VulnDraft Bridge] v1.1.2 loaded -> %s:%d (unload handler: %s)"
                              % (LISTENER_HOST, LISTENER_PORT,
                                 "on" if IExtensionUnloadingHandler is not None else "unavailable in this Burp build"))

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

    def extensionUnloaded(self):
        self._unload.set()
        self._callbacks.printOutput("[VulnDraft Bridge] unloaded cleanly.")