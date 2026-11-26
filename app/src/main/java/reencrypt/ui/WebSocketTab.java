package reencrypt.ui;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.ui.contextmenu.WebSocketMessage;
import burp.api.montoya.ui.editor.extension.ExtensionProvidedWebSocketMessageEditor;
import burp.api.montoya.websocket.Direction;
import reencrypt.ReEncrypt;
import reencrypt.Utils;

/**
 * The Re:Encrypt tab on a WebSocket message (Proxy WebSockets history, Repeater, Intercept).
 *
 * <p>Same behaviour as the HTTP tabs: decrypt on display, re-encrypt on send. Client-to-server frames
 * use request patterns, server-to-client frames response patterns, and targeting matches against the
 * URL of the upgrade request that opened the socket.
 */
public class WebSocketTab extends RequestResponseTab implements ExtensionProvidedWebSocketMessageEditor {

    public WebSocketTab(MontoyaApi api, ReEncrypt reEncrypt, boolean readOnly, ToolType toolType) {
        super(true, api, reEncrypt, readOnly, toolType, true);
    }

    @Override
    public boolean isEnabledFor(WebSocketMessage message) {
        String url = upgradeUrl(message);
        if (url == null) {
            return false;
        }
        // Burp may ask about a frame other than the one on screen; only setMessage switches direction.
        boolean shown = isRequest;
        isRequest = message.direction() == Direction.CLIENT_TO_SERVER;
        try {
            return isEnabledFor(url, message.payload().getBytes());
        } finally {
            isRequest = shown;
        }
    }

    @Override
    public void setMessage(WebSocketMessage message) {
        isRequest = message.direction() == Direction.CLIENT_TO_SERVER;
        String url = upgradeUrl(message);
        setBytes(null, "WS", url == null ? "" : url, message.payload().getBytes());
    }

    @Override
    public ByteArray getMessage() {
        return ByteArray.byteArray(getBytes());
    }

    /** The URL of the request that opened this message's WebSocket, or null. */
    public static String upgradeUrl(WebSocketMessage message) {
        return Utils.urlOf(message.upgradeRequest());
    }
}
