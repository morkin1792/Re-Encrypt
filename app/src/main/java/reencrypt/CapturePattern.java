package reencrypt;

import java.util.HashMap;
import java.util.regex.Pattern;

import burp.api.montoya.MontoyaApi;

public class CapturePattern {
    /**
     * What a field is worth when nobody said otherwise: the Add Pattern dialog starts here, and an
     * imported file that omits the field lands here too, so the two can never drift apart.
     */
    public static final boolean DEFAULT_ENABLED = true;
    public static final boolean DEFAULT_PATCH_PROXY = false;
    public static final boolean DEFAULT_USE_CACHE_SYSTEM = true;
    public static final boolean DEFAULT_SAVE_TO_LOG = true;
    public static final boolean DEFAULT_DETECT_GARBAGE = true;
    public static final boolean DEFAULT_USE_PROJECT_SCOPE = false;
    public static final boolean DEFAULT_IS_REQUEST = true;
    public static final boolean DEFAULT_IS_WEBSOCKET = false;

    boolean enabled, patchProxy, useCacheSystem, saveToLog, useProjectScope;
    String name;
    String captureRegex;
    String urlTargetRegex;
    String decCommand, encCommand;
    PatternType patternType;
    String patternInput; // The user input (header name, param name, or custom regex)
    // Engine fields (null = custom command mode, backward compatible)
    String engineId; // null | "aes" | "rsa"
    HashMap<String, String> engineParams;
    // Skip caching output that looks like a wrong-key result (default on)
    boolean detectGarbage = DEFAULT_DETECT_GARBAGE;
    // Which half of the exchange this pattern applies to. Patterns live in one ordered list, so this
    // is a field rather than a separate list per direction.
    boolean isRequest = DEFAULT_IS_REQUEST;
    // HTTP or WebSocket traffic, never both. For WebSocket messages, isRequest means client -> server.
    boolean isWebSocket = DEFAULT_IS_WEBSOCKET;

    public CapturePattern(String name, String captureRegex, String urlTargetRegex, String decCommand, String encCommand,
            boolean enabled, boolean patchProxy, boolean useCacheSystem, boolean saveToLog, boolean useProjectScope,
            PatternType patternType, String patternInput) {
        this.enabled = enabled;
        this.captureRegex = captureRegex;
        this.urlTargetRegex = urlTargetRegex;
        this.name = name;
        this.decCommand = decCommand;
        this.encCommand = encCommand;
        this.patchProxy = patchProxy;
        this.useCacheSystem = useCacheSystem;
        this.saveToLog = saveToLog;
        this.useProjectScope = useProjectScope;
        this.patternType = patternType;
        this.patternInput = patternInput;
    }

    // Constructor for engine-based patterns
    public CapturePattern(String name, String captureRegex, String urlTargetRegex, boolean enabled, boolean patchProxy,
            boolean useCacheSystem, boolean saveToLog, boolean useProjectScope, PatternType patternType,
            String patternInput, String engineId, HashMap<String, String> engineParams) {
        this(name, captureRegex, urlTargetRegex, "", "", enabled, patchProxy, useCacheSystem, saveToLog,
                useProjectScope, patternType, patternInput);
        this.engineId = engineId;
        this.engineParams = engineParams;
    }

    // Legacy constructor for backward compatibility
    public CapturePattern(String name, String captureRegex, String urlTargetRegex, String decCommand, String encCommand,
            boolean enabled, boolean patchProxy, boolean useCacheSystem, boolean saveToLog) {
        this(name, captureRegex, urlTargetRegex, decCommand, encCommand, enabled, patchProxy, useCacheSystem, saveToLog,
                false, PatternType.CUSTOM_REGEX, captureRegex);
    }

    public boolean isRequest() {
        return isRequest;
    }

    public void setRequest(boolean isRequest) {
        this.isRequest = isRequest;
    }

    public boolean isWebSocket() {
        return isWebSocket;
    }

    /**
     * A WebSocket message is a bare payload with no headers, so Whole Body (shown as "Whole Message")
     * captures all of it rather than what follows the blank line ending HTTP headers. This is the one
     * place that rule lives: the dialog, imports, auto-load and stored configs all come through here.
     */
    public void setWebSocket(boolean isWebSocket) {
        this.isWebSocket = isWebSocket;
        if (patternType == PatternType.WHOLE_BODY) {
            captureRegex = isWebSocket ? WHOLE_FRAME_REGEX : PatternType.WHOLE_BODY.buildRegex("");
        }
    }

    public static final String HTTP_REQUEST = "HTTP request";
    public static final String HTTP_RESPONSE = "HTTP response";
    public static final String WS_TO_SERVER = "WebSocket client → server";
    public static final String WS_TO_CLIENT = "WebSocket server → client";

    /** Where the pattern captures from, in the words of the pattern dialog's choices. */
    public String locationDisplay() {
        if (isWebSocket) {
            return isRequest ? WS_TO_SERVER : WS_TO_CLIENT;
        }
        return isRequest ? HTTP_REQUEST : HTTP_RESPONSE;
    }

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public String getCaptureRegex() {
        return captureRegex;
    }

    public String getURLTargetRegex() {
        return urlTargetRegex;
    }

    public PatternType getPatternType() {
        return patternType;
    }

    public String getPatternInput() {
        return patternInput;
    }

    public boolean isTarget(String url, MontoyaApi api) {
        if (useProjectScope) {
            return api.scope().isInScope(url);
        }
        if (urlTargetRegex == null || urlTargetRegex.isEmpty()) {
            return true; // Empty regex matches all URLs
        }
        return Pattern.compile(urlTargetRegex).matcher(url).find();
    }

    public boolean usesProjectScope() {
        return useProjectScope;
    }

    public boolean shouldPatchProxy(String url, MontoyaApi api) {
        return patchProxy && isTarget(url, api);
    }

    public boolean shouldPatchProxy() {
        return patchProxy;
    }

    public boolean shouldUseCacheSystem() {
        return useCacheSystem;
    }

    public boolean shouldDetectGarbage() {
        return detectGarbage;
    }

    public void setDetectGarbage(boolean detectGarbage) {
        this.detectGarbage = detectGarbage;
    }

    public boolean shouldSaveToLog() {
        return saveToLog;
    }

    public String getName() {
        return name;
    }

    public void setName(String name) {
        this.name = name;
    }

    public String getDecCommand() {
        return decCommand;
    }

    public String getEncCommand() {
        return encCommand;
    }

    public boolean usesEngine() {
        return engineId != null;
    }

    public String getEngineId() {
        return engineId;
    }

    public HashMap<String, String> getEngineParams() {
        return engineParams;
    }

    /** Whole Body on a WebSocket message; see {@link #setWebSocket(boolean)}. */
    static final String WHOLE_FRAME_REGEX = "(?s)(.+)";

    public CapturePattern clone() {
        CapturePattern cloned = new CapturePattern(name, captureRegex, urlTargetRegex, decCommand, encCommand, enabled,
                patchProxy, useCacheSystem, saveToLog, useProjectScope, patternType, patternInput);
        cloned.engineId = this.engineId;
        cloned.engineParams = this.engineParams != null ? new HashMap<>(this.engineParams) : null;
        cloned.detectGarbage = this.detectGarbage;
        cloned.isRequest = this.isRequest;
        cloned.isWebSocket = this.isWebSocket;
        return cloned;
    }
}
