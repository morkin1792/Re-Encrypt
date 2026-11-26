package reencrypt;

/**
 * Enum representing the type of capture pattern.
 */
public enum PatternType {
    HEADER("Header"), PARAMETER_URL_ENCODED("Parameter (URL-encoded)"), PARAMETER_JSON("Parameter (JSON)"),
    WHOLE_BODY("Whole Body"), CUSTOM_REGEX("Custom Regex");

    private final String displayName;

    PatternType(String displayName) {
        this.displayName = displayName;
    }

    public String getDisplayName() {
        return displayName;
    }

    /**
     * Get PatternType from display name (used in dropdown).
     */
    public static PatternType fromDisplayName(String displayName) {
        if (WHOLE_MESSAGE.equals(displayName)) {
            return WHOLE_BODY;
        }
        for (PatternType type : values()) {
            if (type.displayName.equals(displayName)) {
                return type;
            }
        }
        return CUSTOM_REGEX; // Default fallback
    }

    /**
     * Build the regex pattern from type and input value.
     */
    public String buildRegex(String input) {
        switch (this) {
        case HEADER:
            return input.isEmpty() ? null : "(?i)" + input + ": (.*)";
        case PARAMETER_URL_ENCODED:
            return input.isEmpty() ? null : input + "=(.*?)(?:&|$)";
        case PARAMETER_JSON:
            return input.isEmpty() ? null : "\"" + input + "\":\"(.*?)\"";
        case WHOLE_BODY:
            return "(?s)(?<=\\r\\n\\r\\n)(.+)";
        case CUSTOM_REGEX:
            return input;
        default:
            return null;
        }
    }

    /** What Whole Body is called for a WebSocket pattern: a message has no body, the whole of it is captured. */
    public static final String WHOLE_MESSAGE = "Whole Message";

    /** Locations that only exist in an HTTP message, not in a WebSocket one. */
    public boolean isHttpOnly() {
        return this == HEADER || this == PARAMETER_URL_ENCODED;
    }

    public String getDisplayName(boolean websocket) {
        return websocket && this == WHOLE_BODY ? WHOLE_MESSAGE : displayName;
    }

    /** Dropdown entries for an HTTP or a WebSocket pattern. */
    public static String[] getDisplayNames(boolean websocket) {
        java.util.List<String> names = new java.util.ArrayList<>();
        for (PatternType type : values()) {
            if (!websocket || !type.isHttpOnly()) {
                names.add(type.getDisplayName(websocket));
            }
        }
        return names.toArray(new String[0]);
    }
}
