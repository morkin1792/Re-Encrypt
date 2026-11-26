package reencrypt;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.Annotations;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.proxy.http.InterceptedRequest;
import burp.api.montoya.proxy.http.InterceptedResponse;
import burp.api.montoya.proxy.http.ProxyRequestHandler;
import burp.api.montoya.proxy.http.ProxyRequestReceivedAction;
import burp.api.montoya.proxy.http.ProxyRequestToBeSentAction;
import burp.api.montoya.proxy.http.ProxyResponseHandler;
import burp.api.montoya.proxy.http.ProxyResponseReceivedAction;
import burp.api.montoya.proxy.http.ProxyResponseToBeSentAction;
import burp.api.montoya.proxy.websocket.BinaryMessageReceivedAction;
import burp.api.montoya.proxy.websocket.BinaryMessageToBeSentAction;
import burp.api.montoya.proxy.websocket.InterceptedBinaryMessage;
import burp.api.montoya.proxy.websocket.InterceptedTextMessage;
import burp.api.montoya.proxy.websocket.ProxyMessageHandler;
import burp.api.montoya.proxy.websocket.ProxyWebSocketCreation;
import burp.api.montoya.proxy.websocket.ProxyWebSocketCreationHandler;
import burp.api.montoya.proxy.websocket.TextMessageReceivedAction;
import burp.api.montoya.proxy.websocket.TextMessageToBeSentAction;
import burp.api.montoya.websocket.Direction;
import reencrypt.exception.PatternException;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public class ProxyHandler implements ProxyRequestHandler, ProxyResponseHandler, ProxyWebSocketCreationHandler {

    ReEncrypt reEncrypt;
    MontoyaApi api;

    public ProxyHandler(MontoyaApi api, ReEncrypt reEncrypt) {
        this.api = api;
        this.reEncrypt = reEncrypt;
    }

    @Override
    public ProxyRequestReceivedAction handleRequestReceived(InterceptedRequest requestReceived) {
        return ProxyRequestReceivedAction.continueWith(requestReceived);
    }

    public ProxyRequestToBeSentAction handleRequestToBeSent(InterceptedRequest requestToBeSent) {
        try {
            byte[] requestContent = requestToBeSent.toByteArray().getBytes();
            long originalHash = Utils.getHash(requestContent);
            String url = requestToBeSent.url();

            LogData logData = new LogData(ToolType.PROXY.toolName(), true, requestToBeSent.method(), url);
            StringBuilder notes = new StringBuilder("modified by " + App.name);
            requestContent = applyPatch(requestContent, url, true, logData, notes);

            if (Utils.getHash(requestContent) != originalHash) {
                HttpRequest newRequest = HttpRequest.httpRequest(requestToBeSent.httpService(),
                        ByteArray.byteArray(requestContent));
                if (newRequest.hasHeader("Content-Length")) {
                    newRequest = newRequest.withUpdatedHeader("Content-Length", newRequest.body().length() + "");
                }
                return ProxyRequestToBeSentAction.continueWith(newRequest,
                        Annotations.annotations().withNotes(notes.toString()));
            }
        } catch (Exception e) {
            api.logging().raiseErrorEvent("Error patching proxy request: " + e.getMessage());
            return ProxyRequestToBeSentAction.continueWith(requestToBeSent,
                    Annotations.annotations().withNotes("Re:Encrypt error patching request: " + e.getMessage()));
        }
        return ProxyRequestToBeSentAction.continueWith(requestToBeSent);
    }

    public ProxyResponseReceivedAction handleResponseReceived(InterceptedResponse responseReceived) {
        return ProxyResponseReceivedAction.continueWith(responseReceived);
    }

    public ProxyResponseToBeSentAction handleResponseToBeSent(InterceptedResponse responseToBeSent) {
        try {
            byte[] responseContent = responseToBeSent.toByteArray().getBytes();
            long originalHash = Utils.getHash(responseContent);
            String url = responseToBeSent.request().url();

            LogData logData = new LogData(ToolType.PROXY.toolName(), false, responseToBeSent.request().method(), url);
            StringBuilder notes = new StringBuilder("modified by " + App.name);
            responseContent = applyPatch(responseContent, url, false, logData, notes);

            if (Utils.getHash(responseContent) != originalHash) {
                HttpResponse newResponse = HttpResponse.httpResponse(ByteArray.byteArray(responseContent));
                if (newResponse.hasHeader("Content-Length")) {
                    newResponse = newResponse.withUpdatedHeader("Content-Length", newResponse.body().length() + "");
                }
                return ProxyResponseToBeSentAction.continueWith(newResponse,
                        Annotations.annotations().withNotes(notes.toString()));
            }
        } catch (Exception e) {
            api.logging().raiseErrorEvent("Error patching proxy response: " + e.getMessage());
            return ProxyResponseToBeSentAction.continueWith(responseToBeSent,
                    Annotations.annotations().withNotes("Re:Encrypt error patching response: " + e.getMessage()));
        }
        return ProxyResponseToBeSentAction.continueWith(responseToBeSent);
    }

    /**
     * "Patch proxy" for WebSocket frames, both directions. Like HTTP, frames are patched on their way
     * out of the proxy, after any manual intercept. Text and binary frames go through the same byte
     * path; the patterns' regexes read a binary frame as text, as they do an HTTP body.
     */
    @Override
    public void handleWebSocketCreation(ProxyWebSocketCreation creation) {
        String url = Utils.urlOf(creation.upgradeRequest());
        if (url == null) {
            api.logging().raiseErrorEvent(App.name + ": WebSocket upgrade request has no usable URL;"
                    + " Patch proxy is off for this socket.");
            return;
        }
        creation.proxyWebSocket().registerProxyMessageHandler(new ProxyMessageHandler() {
            @Override
            public TextMessageReceivedAction handleTextMessageReceived(InterceptedTextMessage message) {
                return TextMessageReceivedAction.continueWith(message);
            }

            @Override
            public TextMessageToBeSentAction handleTextMessageToBeSent(InterceptedTextMessage message) {
                byte[] payload = message.payload().getBytes(StandardCharsets.UTF_8);
                byte[] patched = patchWebSocketMessage(payload, message.direction(), url, message.annotations());
                return patched == payload ? TextMessageToBeSentAction.continueWith(message)
                        : TextMessageToBeSentAction.continueWith(new String(patched, StandardCharsets.UTF_8));
            }

            @Override
            public BinaryMessageReceivedAction handleBinaryMessageReceived(InterceptedBinaryMessage message) {
                return BinaryMessageReceivedAction.continueWith(message);
            }

            @Override
            public BinaryMessageToBeSentAction handleBinaryMessageToBeSent(InterceptedBinaryMessage message) {
                byte[] payload = message.payload().getBytes();
                byte[] patched = patchWebSocketMessage(payload, message.direction(), url, message.annotations());
                return patched == payload ? BinaryMessageToBeSentAction.continueWith(message)
                        : BinaryMessageToBeSentAction.continueWith(ByteArray.byteArray(patched));
            }
        });
    }

    /** @return the patched frame, or {@code payload} itself (same reference) when nothing changed or it failed */
    byte[] patchWebSocketMessage(byte[] payload, Direction direction, String url, Annotations annotations) {
        boolean isRequest = direction == Direction.CLIENT_TO_SERVER;
        try {
            LogData logData = new LogData(ToolType.PROXY.toolName(), isRequest, "WS", url);
            StringBuilder notes = new StringBuilder("modified by " + App.name);
            byte[] patched = applyPatch(payload, url, isRequest, true, logData, notes);
            if (Arrays.equals(patched, payload)) {
                return payload;
            }
            annotations.setNotes(notes.toString());
            return patched;
        } catch (Exception e) {
            api.logging().raiseErrorEvent("Error patching proxy WebSocket message: " + e.getMessage());
            annotations.setNotes("Re:Encrypt error patching WebSocket message: " + e.getMessage());
            return payload;
        }
    }

    byte[] applyPatch(byte[] content, String url, boolean isRequest, LogData logData, StringBuilder notes)
            throws Exception {
        return applyPatch(content, url, isRequest, false, logData, notes);
    }

    byte[] applyPatch(byte[] content, String url, boolean isRequest, boolean websocket, LogData logData,
            StringBuilder notes) throws Exception {
        for (var pattern : reEncrypt.getConfig().getActivePatterns(isRequest, websocket)) {
            if (!pattern.shouldPatchProxy(url, api))
                continue;
            try {
                OperationResult commandOutput = reEncrypt.searchAndDecrypt(pattern, content, logData);

                if (commandOutput.isFailed()) {
                    if (commandOutput.isCached()) {
                        notes.append(" (decryption failed, using cached output)");
                    } else {
                        // if the command failed and there is no cached output, throw an exception
                        commandOutput.getOutputCheckingExitCode();
                    }
                }
                content = reEncrypt.encryptAndPatch(content, pattern, commandOutput.getOutput(), logData);

            } catch (PatternException e) {
                // Pattern not found, ignore
                continue;
            }
            // Other exceptions (CommandException, IOException) propagate
        }
        return content;
    }
}