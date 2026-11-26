package reencrypt.ui;

import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Font;
import java.util.Optional;

import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.ScrollPaneConstants;

import burp.api.montoya.ui.Selection;
import burp.api.montoya.ui.editor.Editor;
import burp.api.montoya.ui.editor.HttpRequestEditor;
import burp.api.montoya.ui.editor.HttpResponseEditor;
import burp.api.montoya.ui.editor.WebSocketMessageEditor;
import reencrypt.CapturePattern;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.core.ByteArray;

public class RequestResponseEditor {
    CapturePattern pattern;
    // Exactly one of the three typed editors is set; `editor` is that same one, for the shared calls.
    HttpRequestEditor httpRequestEditor;
    HttpResponseEditor httpResponseEditor;
    WebSocketMessageEditor webSocketEditor;
    Editor editor;
    int size;

    // Alert state
    /** Set when this editor decodes the message on screen; see {@link #isDecoded()}. */
    private boolean decoded = false;
    private String decodeAlertMessage = "";
    private Color decodeAlertColor = Color.BLACK;
    private String encodeAlertMessage = "";
    private Color encodeAlertColor = Color.BLACK;

    // Per-editor alert components
    private final JPanel wrapperPanel;
    private final JTextArea alertArea;
    private final JScrollPane alertScrollPane;
    private static final Font ALERT_FONT = new Font("Hack", Font.BOLD, 13);

    public RequestResponseEditor(HttpRequestEditor httpRequestEditor) {
        this((Editor) httpRequestEditor);
        this.httpRequestEditor = httpRequestEditor;
    }

    public RequestResponseEditor(HttpResponseEditor httpResponseEditor) {
        this((Editor) httpResponseEditor);
        this.httpResponseEditor = httpResponseEditor;
    }

    public RequestResponseEditor(WebSocketMessageEditor webSocketEditor) {
        this((Editor) webSocketEditor);
        this.webSocketEditor = webSocketEditor;
    }

    private RequestResponseEditor(Editor editor) {
        this.editor = editor;
        this.size = 0;
        this.alertArea = createAlertArea();
        this.alertScrollPane = createAlertScrollPane(alertArea);
        this.wrapperPanel = createWrapperPanel(editor.uiComponent());
    }

    private JTextArea createAlertArea() {
        JTextArea area = new JTextArea(0, 0);
        area.setLineWrap(true);
        area.setFont(ALERT_FONT);
        // Focusable so the message can be selected/copied (e.g. to share an error),
        // but not editable so it stays read-only and keeps the same appearance.
        area.setFocusable(true);
        area.setEditable(false);
        area.setVisible(false);
        return area;
    }

    private JScrollPane createAlertScrollPane(JTextArea alertArea) {
        JScrollPane scrollPane = new JScrollPane(alertArea);
        scrollPane.setVerticalScrollBarPolicy(ScrollPaneConstants.VERTICAL_SCROLLBAR_AS_NEEDED);
        scrollPane.setVisible(false);
        return scrollPane;
    }

    private JPanel createWrapperPanel(Component editorComponent) {
        JPanel panel = new JPanel(new BorderLayout());
        panel.add(alertScrollPane, BorderLayout.NORTH);
        panel.add(editorComponent, BorderLayout.CENTER);
        return panel;
    }

    /**
     * Update the alert display based on priority: 1. Encode alert (if present) 2.
     * Decode alert (otherwise)
     */
    private void updateAlertDisplay() {
        String message;
        Color color;

        if (!encodeAlertMessage.isEmpty()) {
            message = encodeAlertMessage;
            color = encodeAlertColor;
        } else {
            message = decodeAlertMessage;
            color = decodeAlertColor;
        }

        alertArea.setText(message);
        alertArea.setForeground(color);
        boolean visible = message != null && !message.trim().isEmpty();
        alertArea.setVisible(visible);
        alertScrollPane.setVisible(visible);
    }

    public void setDecodeAlert(String message, Color color) {
        this.decodeAlertMessage = message == null ? "" : message;
        this.decodeAlertColor = color;
        updateAlertDisplay();
    }

    public void setEncodeAlert(String message, Color color) {
        this.encodeAlertMessage = message == null ? "" : message;
        this.encodeAlertColor = color;
        updateAlertDisplay();
    }

    /**
     * Clear all alerts
     */
    public void clearAlerts() {
        this.decodeAlertMessage = "";
        this.encodeAlertMessage = "";
        updateAlertDisplay();
    }

    public Component uiComponent() {
        return wrapperPanel;
    }

    public Component editorComponent() {
        return editor.uiComponent();
    }

    public boolean isModified() {
        return editor.isModified();
    }

    public int caretPosition() {
        return editor.caretPosition();
    }

    public void setCaretPosition(int position) {
        if (size <= 0 || position < 0)
            return;
        if (position > size) {
            position = size;
        }
        editor.setCaretPosition(position);
    }

    public void setPattern(CapturePattern pattern) {
        this.pattern = pattern;
    }

    /**
     * Whether this editor is showing plaintext decoded from the message currently on screen.
     *
     * <p>An editor exists for every active pattern, including patterns scoped to other endpoints, and
     * such an editor keeps whatever it decoded from an earlier message. Only an editor that decoded the
     * current one may re-encrypt back into it.
     */
    public boolean isDecoded() {
        return decoded;
    }

    public void setDecoded(boolean decoded) {
        this.decoded = decoded;
    }

    public CapturePattern getPattern() {
        return pattern;
    }

    public void setBytes(HttpService httpService, byte[] data) {
        if (webSocketEditor != null) {
            webSocketEditor.setContents(ByteArray.byteArray(data));
        } else if (httpResponseEditor != null) {
            httpResponseEditor.setResponse(HttpResponse.httpResponse(ByteArray.byteArray(data)));
        } else {
            httpRequestEditor.setRequest(HttpRequest.httpRequest(httpService, ByteArray.byteArray(data)));
        }
        this.size = data.length;
    }

    public byte[] getBytes() {
        if (webSocketEditor != null) {
            return webSocketEditor.getContents().getBytes();
        } else if (httpResponseEditor != null) {
            return httpResponseEditor.getResponse().toByteArray().getBytes();
        } else {
            return httpRequestEditor.getRequest().toByteArray().getBytes();
        }
    }

    public Optional<Selection> selection() {
        return editor.selection();
    }
}