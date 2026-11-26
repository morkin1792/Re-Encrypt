package reencrypt;

import java.awt.Component;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import javax.swing.JMenuItem;

import burp.api.montoya.core.Range;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import burp.api.montoya.ui.contextmenu.MessageEditorHttpRequestResponse;
import burp.api.montoya.ui.contextmenu.MessageEditorHttpRequestResponse.SelectionContext;
import burp.api.montoya.ui.contextmenu.WebSocketContextMenuEvent;
import burp.api.montoya.ui.contextmenu.WebSocketEditorEvent;
import burp.api.montoya.ui.contextmenu.WebSocketMessage;
import burp.api.montoya.websocket.Direction;
import reencrypt.ui.SettingsTab;
import reencrypt.ui.WebSocketTab;

/**
 * Adds "Analyze ... using Re:Encrypt" context-menu items: a selection (sent as a ciphertext string)
 * or a whole request/response (the analyzer window then auto-locates the ciphertext).
 */
public class AnalyzeContextMenuProvider implements ContextMenuItemsProvider {

    private final SettingsTab settingsTab;

    public AnalyzeContextMenuProvider(SettingsTab settingsTab) {
        this.settingsTab = settingsTab;
    }

    @Override
    public List<Component> provideMenuItems(ContextMenuEvent event) {
        List<Component> items = new ArrayList<>();

        Optional<MessageEditorHttpRequestResponse> editorOpt = event.messageEditorRequestResponse();
        if (editorOpt.isPresent()) {
            MessageEditorHttpRequestResponse m = editorOpt.get();
            Optional<Range> sel = m.selectionOffsets();
            if (sel.isPresent()) {
                JMenuItem item = new JMenuItem("Analyze selection using Re:Encrypt");
                item.addActionListener(e -> {
                    String text = extractSelection(m, sel.get());
                    if (text != null && !text.isEmpty()) {
                        settingsTab.analyzePasted(text, urlOf(m.requestResponse()));
                    }
                });
                items.add(item);
                return items;
            }
            HttpRequestResponse rr = m.requestResponse();
            if (rr != null) {
                items.add(sendRequestItem(rr));
                return items;
            }
        }

        List<HttpRequestResponse> selected = event.selectedRequestResponses();
        if (selected != null && !selected.isEmpty()) {
            items.add(sendRequestItem(selected.get(0)));
        }
        return items;
    }

    /** The same items on WebSocket messages: the open message (or a selection in it), or the selected row. */
    @Override
    public List<Component> provideMenuItems(WebSocketContextMenuEvent event) {
        Optional<WebSocketEditorEvent> editorOpt = event.messageEditorWebSocket();
        WebSocketMessage message;
        String text;
        String label = "Analyze ciphertext using Re:Encrypt";
        if (editorOpt.isPresent()) {
            WebSocketEditorEvent editor = editorOpt.get();
            message = editor.webSocketMessage();
            text = editor.getContents().toString();
            Optional<Range> sel = editor.selectionOffsets();
            if (sel.isPresent()) {
                int a = Math.max(0, sel.get().startIndexInclusive());
                int b = Math.min(text.length(), sel.get().endIndexExclusive());
                if (a < b) {
                    text = text.substring(a, b);
                    label = "Analyze selection using Re:Encrypt";
                }
            }
        } else if (event.selectedWebSocketMessages() != null && !event.selectedWebSocketMessages().isEmpty()) {
            message = event.selectedWebSocketMessages().get(0);
            text = message.payload().toString();
        } else {
            return List.of();
        }
        if (text.isEmpty()) {
            return List.of();
        }
        String url = message == null ? null : WebSocketTab.upgradeUrl(message);
        boolean serverFrame = message != null && message.direction() == Direction.SERVER_TO_CLIENT;
        String payload = text;
        JMenuItem item = new JMenuItem(label);
        item.addActionListener(e -> settingsTab.analyzeWebSocketMessage(payload, url, serverFrame));
        return List.of(item);
    }

    private JMenuItem sendRequestItem(HttpRequestResponse rr) {
        JMenuItem item = new JMenuItem("Analyze ciphertext using Re:Encrypt");
        item.addActionListener(e -> {
            String req = rr.request() != null ? rr.request().toString() : "";
            boolean hasResp = rr.hasResponse();
            String resp = hasResp ? rr.response().toString() : null;
            settingsTab.analyzeRequestResponse(req, hasResp, resp, urlOf(rr));
        });
        return item;
    }

    /** The URL the message came from, so a pattern created from it can pre-fill its target scope. */
    private static String urlOf(HttpRequestResponse rr) {
        try {
            return rr != null && rr.request() != null ? rr.request().url() : null;
        } catch (Exception e) {
            return null; // a request with no service has no URL
        }
    }

    private String extractSelection(MessageEditorHttpRequestResponse m, Range range) {
        try {
            boolean wantResponse = m.selectionContext() == SelectionContext.RESPONSE
                    && m.requestResponse().hasResponse();
            String full = wantResponse ? m.requestResponse().response().toString()
                    : m.requestResponse().request().toString();
            int a = Math.max(0, range.startIndexInclusive());
            int b = Math.min(full.length(), range.endIndexExclusive());
            return a < b ? full.substring(a, b) : null;
        } catch (Exception ex) {
            return null;
        }
    }
}
