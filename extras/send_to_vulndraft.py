# Send to VulnDraft - Burp context-menu bridge (legacy Extender API / Jython)
# Install: Burp > Extensions > Options > Python Environment > set jython-standalone.jar
#          Burp > Extensions > Add > type: Python > choose this file
# Usage:   run `python vulndraft.py --burp-listen` then right-click any request > Extensions > Send to VulnDraft
from burp import IBurpExtender, IContextMenuFactory
from javax.swing import JMenuItem
import httplib
import json

LISTENER_HOST = "127.0.0.1"
LISTENER_PORT = 8787


class BurpExtender(IBurpExtender, IContextMenuFactory):
    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()
        callbacks.setExtensionName("VulnDraft Bridge")
        callbacks.registerContextMenuFactory(self)
        callbacks.printOutput("[VulnDraft Bridge] loaded -> %s:%d" % (LISTENER_HOST, LISTENER_PORT))

    def createMenuItems(self, invocation):
        self._invocation = invocation
        return [JMenuItem("Send to VulnDraft", actionPerformed=self.on_menu_click)]

    def on_menu_click(self, event):
        try:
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
            conn = httplib.HTTPConnection(LISTENER_HOST, LISTENER_PORT, timeout=10)
            conn.request("POST", "/", payload, {"Content-Type": "application/json"})
            resp = conn.getresponse()
            self._callbacks.printOutput("[VulnDraft Bridge] HTTP %s: %s" % (resp.status, resp.read()))
            conn.close()
        except Exception as exc:
            self._callbacks.printOutput("[VulnDraft Bridge] send failed: %s" % exc)