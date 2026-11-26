package reencrypt;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.List;

import org.junit.jupiter.api.Test;

import reencrypt.exception.PatternException;

/**
 * A WebSocket frame is a bare payload: "Whole Body" must capture all of it, and "Patch proxy" must
 * decrypt + re-encrypt it like an HTTP body.
 */
class WebSocketPatchTest {

    private static final String URL = "https://chat.example/socket";

    private static CapturePattern wholeBody(String dec, String enc) {
        PatternType type = PatternType.WHOLE_BODY;
        // enabled, patchProxy on, no cache, no log, no project scope
        return new CapturePattern("ws", type.buildRegex(""), "", dec, enc, true, true, false, false, false, type, "");
    }

    @Test
    void wholeBodyCapturesTheEntireFrame() throws Exception {
        byte[] frame = "c2VjcmV0".getBytes(StandardCharsets.UTF_8);
        CapturePattern pattern = wholeBody("", "");

        // The HTTP regex needs the blank line after headers, which a frame does not have.
        assertThrows(PatternException.class, () -> ReEncrypt.searchPattern(pattern.getCaptureRegex(), frame));
        pattern.setWebSocket(true);
        assertArrayEquals(new int[] { 0, frame.length }, ReEncrypt.searchPattern(pattern.getCaptureRegex(), frame));
        // ...and back: switching to HTTP restores the HTTP regex. Other types never change.
        pattern.setWebSocket(false);
        assertEquals(PatternType.WHOLE_BODY.buildRegex(""), pattern.getCaptureRegex());
        CapturePattern json = new CapturePattern("j", "\"d\":\"(.*?)\"", "", "", "", true, true, false, false,
                false, PatternType.PARAMETER_JSON, "d");
        json.setWebSocket(true);
        assertEquals("\"d\":\"(.*?)\"", json.getCaptureRegex());
    }

    @Test
    void spansAreByteOffsetsEvenAfterMultiByteText() throws Exception {
        // "Joao" with a tilde and an emoji: 6 extra UTF-8 bytes before the ciphertext.
        byte[] frame = "{\"user\":\"Jo\u00e3o \ud83d\ude00\",\"data\":\"QUJD\"}".getBytes(StandardCharsets.UTF_8);
        int[] span = ReEncrypt.searchPattern("\"data\":\"(.*?)\"", frame);
        assertEquals("QUJD", new String(frame, span[0], span[1] - span[0], StandardCharsets.UTF_8));
    }

    @Test
    void anImportCannotPutAnHttpOnlyTypeOnAWebSocketPattern() {
        var result = ConfigJson.fromFile("{\"reencrypt\":1,\"patterns\":[{\"name\":\"h\",\"isWebSocket\":true,"
                + "\"patternType\":\"HEADER\",\"patternInput\":\"X-Enc\"}]}");
        assertTrue(result.patterns.isEmpty());
        assertEquals(1, result.errors.size(), result.errors.toString());
    }

    @Test
    void aPatternRunsOnHttpOrOnWebSocketNeverBoth() {
        Config config = new Config(FakePersistence.create());
        CapturePattern http = wholeBody("", "");
        http.setName("http");
        CapturePattern ws = wholeBody("", "");
        ws.setName("ws");
        ws.setWebSocket(true);
        config.addPattern(http);
        config.addPattern(ws);

        assertEquals(List.of("http"), names(config.getActivePatterns(true)));
        assertEquals(List.of("ws"), names(config.getActivePatterns(true, true)));
        // A file written with the HTTP Whole Body regex still gets the whole-frame one.
        assertEquals(CapturePattern.WHOLE_FRAME_REGEX, ConfigJson.fromFile("{\"reencrypt\":1,\"patterns\":[{"
                + "\"name\":\"f\",\"isWebSocket\":true,\"patternType\":\"WHOLE_BODY\",\"captureRegex\":\""
                + PatternType.WHOLE_BODY.buildRegex("").replace("\\", "\\\\") + "\"}]}").patterns.get(0).getCaptureRegex());
        assertEquals(CapturePattern.WHOLE_FRAME_REGEX, config.getActivePatterns(true, true)[0].getCaptureRegex());
        assertEquals(CapturePattern.HTTP_REQUEST, http.locationDisplay());
        assertEquals(CapturePattern.WS_TO_SERVER, ws.locationDisplay());
    }

    @Test
    void theChoiceSurvivesAFileAndOldFilesStayHttp() {
        CapturePattern ws = wholeBody("", "");
        ws.setWebSocket(true);
        assertTrue(ConfigJson.fromFile(ConfigJson.toFile(List.of(ws), null, false)).patterns.get(0).isWebSocket());

        // Everything written before WebSocket support was HTTP.
        CapturePattern old = ConfigJson.fromFile("{\"reencrypt\":1,\"patterns\":[{\"name\":\"old\"}]}").patterns.get(0);
        assertFalse(old.isWebSocket());
    }

    @Test
    void theDropdownFollowsTheChoice() {
        assertEquals(List.of("Header", "Parameter (URL-encoded)", "Parameter (JSON)", "Whole Body", "Custom Regex"),
                List.of(PatternType.getDisplayNames(false)));
        assertEquals(List.of("Parameter (JSON)", PatternType.WHOLE_MESSAGE, "Custom Regex"),
                List.of(PatternType.getDisplayNames(true)));
        assertEquals(PatternType.WHOLE_BODY, PatternType.fromDisplayName(PatternType.WHOLE_MESSAGE));
    }

    private static List<String> names(CapturePattern[] patterns) {
        return java.util.Arrays.stream(patterns).map(CapturePattern::getName).toList();
    }

    @Test
    void patchProxyRewritesAFrameAndLeavesUnmatchedOnesAlone() throws Exception {
        if (System.getProperty("os.name").toLowerCase().contains("win")) {
            return;
        }
        Config config = new Config(FakePersistence.create());
        // decrypt = rot13, encrypt = upper-case: the output proves both ran, in order
        CapturePattern pattern = wholeBody("tr a-zA-Z n-za-mN-ZA-M < {FILE}", "tr a-z A-Z < {FILE}");
        pattern.setWebSocket(true);
        config.addPattern(pattern);
        ProxyHandler handler = new ProxyHandler(null, new ReEncrypt(config));

        byte[] frame = "uryyb".getBytes(StandardCharsets.UTF_8);
        byte[] patched = handler.applyPatch(frame, URL, true, true, new LogData("Proxy", true, "WS", URL),
                new StringBuilder());
        assertEquals("HELLO", new String(patched, StandardCharsets.UTF_8));

        // A response-direction frame has no response pattern, so it passes through untouched.
        byte[] untouched = handler.applyPatch(frame, URL, false, true, new LogData("Proxy", false, "WS", URL),
                new StringBuilder());
        assertArrayEquals(frame, untouched);
    }
}
