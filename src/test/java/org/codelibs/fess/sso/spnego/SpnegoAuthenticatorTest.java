/*
 * Copyright 2012-2025 CodeLibs Project and the Others.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND,
 * either express or implied. See the License for the specific language
 * governing permissions and limitations under the License.
 */
package org.codelibs.fess.sso.spnego;

import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import org.codelibs.core.misc.DynamicProperties;
import org.codelibs.fess.api.v2.handlers.LoginRateLimiter;
import org.codelibs.fess.exception.SsoLoginException;
import org.codelibs.fess.exception.SsoStateException;
import org.codelibs.fess.helper.ActivityHelper;
import org.codelibs.fess.mylasta.direction.FessConfig;
import org.codelibs.fess.unit.LogCapturingAppender;
import org.codelibs.fess.unit.UnitFessTestCase;
import org.codelibs.fess.util.ComponentUtil;
import org.codelibs.spnego.SpnegoHttpFilter.Constants;
import org.codelibs.spnego.SpnegoProvider;
import org.dbflute.optional.OptionalThing;
import org.ietf.jgss.GSSException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInfo;
import org.lastaflute.web.login.credential.LoginCredential;

import jakarta.servlet.http.HttpServletRequest;

public class SpnegoAuthenticatorTest extends UnitFessTestCase {

    @Override
    protected void setUp(TestInfo testInfo) throws Exception {
        super.setUp(testInfo);
    }

    @Override
    protected void tearDown(TestInfo testInfo) throws Exception {
        // Ensure spnego.* system properties possibly set by a test do not leak.
        final DynamicProperties systemProperties = ComponentUtil.getSystemProperties();
        systemProperties.remove("spnego.logger.level");
        systemProperties.remove("spnego.allowed.realms");
        systemProperties.remove("spnego.login.client.module");
        systemProperties.remove("spnego.exclude.dirs");
        super.tearDown(testInfo);
    }

    /** Builds a request stub that answers only getHeader(), which is all the check reads. */
    private HttpServletRequest requestWithAuthz(final String value) {
        return (HttpServletRequest) Proxy.newProxyInstance(getClass().getClassLoader(), new Class<?>[] { HttpServletRequest.class },
                (proxy, method, args) -> "getHeader".equals(method.getName()) ? value : null);
    }

    /**
     * Encodes credentials only. Header separator tests must build their header literally, because
     * {@link #basic(String)} hardcodes a single space and would hide the very divergence they check.
     */
    private static String token(final String credentials) {
        return Base64.getEncoder().encodeToString(credentials.getBytes(StandardCharsets.UTF_8));
    }

    private static String basic(final String credentials) {
        return "Basic " + token(credentials);
    }

    /** Builds a one-character string without a source escape, keeping raw break characters out of this file. */
    private static String ch(final int codePoint) {
        return String.valueOf((char) codePoint);
    }

    /**
     * {@code /sso} is anonymous, so whatever one rejected handshake writes to the log is what an
     * unbounded loop of them writes. Every failure the client's own token decides must therefore be
     * reported by message ({@code SsoStateException}) rather than by stack trace
     * ({@code SsoLoginException}).
     *
     * <p>{@code GSSException} is the one that used to be reported by trace, and it is the cheapest
     * of the three to provoke: a token of three Base64 characters decodes and then fails inside
     * {@code acceptSecContext}. A replayed authenticator lands here too.
     */
    @Test
    public void test_isHandshakeRefusal_coversEveryClientChosenFailure() {
        final SpnegoAuthenticator authenticator = new SpnegoAuthenticator();

        // The header the library refuses to try at all.
        assertTrue(authenticator.isHandshakeRefusal(new UnsupportedOperationException("NTLM not supported")));
        // The token the strict Base64 decoder rejects.
        assertTrue(authenticator.isHandshakeRefusal(new IllegalArgumentException("Illegal base64 character")));
        // The token that decodes but the acceptor will not take.
        assertTrue(authenticator.isHandshakeRefusal(new GSSException(GSSException.DEFECTIVE_TOKEN)));
        assertTrue(authenticator.isHandshakeRefusal(new GSSException(GSSException.FAILURE, -1, "Request is a replay (34)")));

        // A fault of this server keeps its stack trace: initialization failures are wrapped in a
        // plain SsoLoginException, and anything unforeseen from the library is not one of the three.
        assertFalse(authenticator.isHandshakeRefusal(new SsoLoginException("Failed to initialize SPNEGO.")));
        assertFalse(authenticator.isHandshakeRefusal(new NullPointerException()));
        assertFalse(authenticator.isHandshakeRefusal(new RuntimeException("unexpected")));
    }

    @Test
    public void test_getBasicRealm() {
        // Only a Basic header carrying a realm yields one.
        assertEquals("FOREIGN.EXAMPLE", SpnegoAuthenticator.getBasicRealm(basic("alice@FOREIGN.EXAMPLE:secret")));
        // The library strips a NetBIOS domain prefix before authenticating, so the realm is what
        // follows '@', not the prefix.
        assertEquals("FOREIGN.EXAMPLE", SpnegoAuthenticator.getBasicRealm(basic("CORP\\alice@FOREIGN.EXAMPLE:secret")));
        // A password containing '@' or ':' must not be mistaken for a realm.
        assertEquals("FOREIGN.EXAMPLE", SpnegoAuthenticator.getBasicRealm(basic("alice@FOREIGN.EXAMPLE:p@ss:word")));

        // No realm to check.
        assertNull(SpnegoAuthenticator.getBasicRealm(null));
        assertNull(SpnegoAuthenticator.getBasicRealm(basic("alice:secret")));
        assertNull(SpnegoAuthenticator.getBasicRealm(basic("CORP\\alice:secret")));
        assertNull(SpnegoAuthenticator.getBasicRealm(basic("alice@:secret")));
        // Other schemes carry the realm in the principal instead and are validated after the
        // handshake; they must not be decoded here.
        assertNull(SpnegoAuthenticator.getBasicRealm("Negotiate YIIFoAYGKwYBBQUCoIIF"));
        assertNull(SpnegoAuthenticator.getBasicRealm("Basic"));
        // A malformed token belongs to the library to reject, not to this check.
        assertNull(SpnegoAuthenticator.getBasicRealm("Basic !!!not-base64!!!"));
    }

    @Test
    public void test_getBasicRealm_realmFollowsTheLastAtSign() {
        // Kerberos takes the realm after the LAST '@': KerberosPrincipal("alice@a@PARTNER.EXAMPLE")
        // normalizes to name "alice@PARTNER.EXAMPLE" and realm "PARTNER.EXAMPLE", and the library
        // hands the typed name straight to the login module, so that is the realm an AS-REQ would
        // reach. Reading the first '@' instead names a realm that exists nowhere, which the allow
        // list can only ever refuse. Built literally so the header is visible at the call site.
        assertEquals("PARTNER.EXAMPLE", SpnegoAuthenticator.getBasicRealm("Basic " + token("alice@a@PARTNER.EXAMPLE:secret")));
        // A name ending in '@' names an empty realm, which KerberosPrincipal rejects outright, so
        // there is nothing for the allow list to decide.
        assertNull(SpnegoAuthenticator.getBasicRealm("Basic " + token("alice@a@:secret")));
    }

    @Test
    public void test_getBasicRealm_separatorMatchesLibraryParsing() {
        // SpnegoProvider#parseAuthHeader matches the scheme case-insensitively and then skips a run
        // of any whitespace, possibly empty. Every header below is authenticated by the library, so
        // each one has to yield its realm here as well; a header this check cannot read is a header
        // the spnego.allowed.realms list cannot govern. These are built literally on purpose.
        final String credentials = token("alice@PARTNER.COM:secret");
        assertEquals("PARTNER.COM", SpnegoAuthenticator.getBasicRealm("Basic " + credentials));
        assertEquals("PARTNER.COM", SpnegoAuthenticator.getBasicRealm("Basic\t" + credentials));
        assertEquals("PARTNER.COM", SpnegoAuthenticator.getBasicRealm("Basic\t " + credentials));
        // No separator at all: the library takes everything after the scheme as the token.
        assertEquals("PARTNER.COM", SpnegoAuthenticator.getBasicRealm("Basic" + credentials));
        assertEquals("PARTNER.COM", SpnegoAuthenticator.getBasicRealm("basic\t" + credentials));
        assertEquals("PARTNER.COM", SpnegoAuthenticator.getBasicRealm("BASIC" + credentials));

        // A user name without a realm names nothing to check, whichever separator was used.
        assertNull(SpnegoAuthenticator.getBasicRealm("Basic\t" + token("alice:secret")));
        assertNull(SpnegoAuthenticator.getBasicRealm("Basic" + token("CORP\\alice:secret")));
    }

    @Test
    public void test_getBasicRealm_ignoresNonBasicAndTokenlessHeaders() {
        // A Negotiate token is not Basic credentials; decoding it here would invent a realm from
        // arbitrary bytes. The realm of that path comes from the principal after the handshake.
        assertNull(SpnegoAuthenticator.getBasicRealm("Negotiate " + token("alice@PARTNER.COM:secret")));
        // A scheme with no token authenticates nobody, so there is no realm to reject.
        assertNull(SpnegoAuthenticator.getBasicRealm("Basic"));
        assertNull(SpnegoAuthenticator.getBasicRealm("Basic   "));
        assertNull(SpnegoAuthenticator.getBasicRealm("Basic\t"));
        assertNull(SpnegoAuthenticator.getBasicRealm(""));
        assertNull(SpnegoAuthenticator.getBasicRealm("Basi"));
    }

    @Test
    public void test_getBasicUserName() {
        assertEquals("alice", SpnegoAuthenticator.getBasicUserName(basic("alice:secret")));
        assertEquals("alice", SpnegoAuthenticator.getBasicUserName(basic("CORP\\alice:secret")));
        assertEquals("alice@PARTNER.EXAMPLE", SpnegoAuthenticator.getBasicUserName(basic("alice@PARTNER.EXAMPLE:secret")));
        assertEquals("alice", SpnegoAuthenticator.getBasicUserName("basic\t" + token("alice:secret")));
        assertNull(SpnegoAuthenticator.getBasicUserName(null));
        assertNull(SpnegoAuthenticator.getBasicUserName("Negotiate YIIFoAYGKwYBBQUCoIIF"));
        assertNull(SpnegoAuthenticator.getBasicUserName("Basic"));
        assertNull(SpnegoAuthenticator.getBasicUserName("Basic !!!not-base64!!!"));
    }

    /** Wires the limiter, its thresholds and a recording audit helper the Basic throttle reads. */
    private List<String> wireBasicThrottle(final int perIp, final int perUser) {
        ComponentUtil.register(new LoginRateLimiter(), "loginRateLimiter");
        ComponentUtil.setFessConfig(new FessConfig.SimpleImpl() {
            private static final long serialVersionUID = 1L;

            @Override
            public Integer getThemeApiLoginRateLimitPerIpPerMinuteAsInteger() {
                return perIp;
            }

            @Override
            public Integer getThemeApiLoginRateLimitPerUserPerMinuteAsInteger() {
                return perUser;
            }

            @Override
            public Integer getThemeApiLoginLockoutSecondsAsInteger() {
                return 900;
            }
        });
        final List<String> failures = new CopyOnWriteArrayList<>();
        ComponentUtil.register(new ActivityHelper() {
            @Override
            public void loginFailure(final OptionalThing<LoginCredential> credential) {
                failures.add(credential.map(c -> ((SpnegoCredential) c).getUserId()).orElse("-"));
            }
        }, "activityHelper");
        return failures;
    }

    private static SpnegoAuthenticator authenticatorFrom(final String clientIp) {
        return new SpnegoAuthenticator() {
            @Override
            protected String getClientIp(final HttpServletRequest request) {
                return clientIp;
            }
        };
    }

    @Test
    public void test_basicFailure_isAuditedAndCountedAgainstTheUser() {
        final List<String> failures = wireBasicThrottle(100, 2);
        try {
            final SpnegoAuthenticator authenticator = authenticatorFrom("192.0.2.1");
            final HttpServletRequest request = requestWithAuthz(basic("carol:wrong"));
            authenticator.throttleBasicAttempt(request, "carol");
            authenticator.recordBasicFailure(request, "carol");
            authenticator.throttleBasicAttempt(request, "carol");
            authenticator.recordBasicFailure(request, "carol");
            assertEquals(List.of("carol", "carol"), failures);
            // The allowance is used up: the third guess never reaches the KDC.
            final SsoStateException e = assertThrows(SsoStateException.class, () -> authenticator.throttleBasicAttempt(request, "carol"));
            assertFalse(e.getMessage().contains("wrong"));
            // Another user from the same address, and the same user from another address, are unaffected.
            authenticator.throttleBasicAttempt(request, "dave");
            authenticatorFrom("192.0.2.2").throttleBasicAttempt(request, "carol");
        } finally {
            ComponentUtil.setFessConfig(null);
        }
    }

    @Test
    public void test_basicFailure_spellingsOfOneAccountShareTheAllowance() {
        final List<String> failures = wireBasicThrottle(100, 2);
        try {
            final SpnegoAuthenticator authenticator = authenticatorFrom("192.0.2.1");
            final HttpServletRequest request = requestWithAuthz(basic("carol:wrong"));
            authenticator.throttleBasicAttempt(request, "carol");
            authenticator.recordBasicFailure(request, "carol");
            authenticator.throttleBasicAttempt(request, "CAROL@EXAMPLE.TEST");
            authenticator.recordBasicFailure(request, "CAROL@EXAMPLE.TEST");
            // The allowance of the account is used up whichever way the name is written.
            assertThrows(SsoStateException.class, () -> authenticator.throttleBasicAttempt(request, "Carol"));
            assertThrows(SsoStateException.class, () -> authenticator.throttleBasicAttempt(request, "EXAMPLE\\carol"));
            assertThrows(SsoStateException.class, () -> authenticator.throttleBasicAttempt(request, "carol@other.test"));
            // A different account is unaffected.
            authenticator.throttleBasicAttempt(request, "dave");
        } finally {
            ComponentUtil.setFessConfig(null);
        }
    }

    @Test
    public void test_basicAttempts_areBoundedPerAddress() {
        wireBasicThrottle(3, 100);
        try {
            final SpnegoAuthenticator authenticator = authenticatorFrom("192.0.2.3");
            final HttpServletRequest request = requestWithAuthz(basic("x:y"));
            for (int i = 0; i < 3; i++) {
                authenticator.throttleBasicAttempt(request, "user" + i);
            }
            assertThrows(SsoStateException.class, () -> authenticator.throttleBasicAttempt(request, "user9"));
        } finally {
            ComponentUtil.setFessConfig(null);
        }
    }

    @Test
    public void test_basicAttempt_withAnOverlongNameIsRefused() {
        wireBasicThrottle(100, 100);
        try {
            final SpnegoAuthenticator authenticator = authenticatorFrom("192.0.2.6");
            final HttpServletRequest request = requestWithAuthz(basic("x:y"));
            authenticator.throttleBasicAttempt(request, "a".repeat(100));
            assertThrows(SsoStateException.class, () -> authenticator.throttleBasicAttempt(request, "a".repeat(101)));
        } finally {
            ComponentUtil.setFessConfig(null);
        }
    }

    @Test
    public void test_basicSuccess_clearsTheAllowance() {
        wireBasicThrottle(100, 1);
        try {
            final SpnegoAuthenticator authenticator = authenticatorFrom("192.0.2.4");
            final HttpServletRequest request = requestWithAuthz(basic("carol:x"));
            authenticator.recordBasicFailure(request, "carol");
            assertThrows(SsoStateException.class, () -> authenticator.throttleBasicAttempt(request, "carol"));
            authenticator.clearBasicThrottle(request, "carol");
            authenticator.throttleBasicAttempt(request, "carol");
        } finally {
            ComponentUtil.setFessConfig(null);
        }
    }

    @Test
    public void test_basicSuccess_doesNotResetTheAddressAllowanceForGuessesAtOthers() {
        wireBasicThrottle(10, 100);
        try {
            final SpnegoAuthenticator authenticator = authenticatorFrom("192.0.2.7");
            final HttpServletRequest request = requestWithAuthz(basic("x:y"));
            int guessesAnswered = 0;
            // Nine wrong guesses at nine accounts, then one correct login that clears the throttle, three times over.
            for (int round = 0; round < 3; round++) {
                for (int i = 0; i < 9; i++) {
                    try {
                        authenticator.throttleBasicAttempt(request, "victim" + round + "-" + i);
                        guessesAnswered++;
                    } catch (final SsoStateException refused) {
                        // refused before the directory is asked
                    }
                }
                try {
                    authenticator.throttleBasicAttempt(request, "attacker");
                    authenticator.clearBasicThrottle(request, "attacker");
                } catch (final SsoStateException refused) {
                    // the address allowance is already used up
                }
            }
            assertTrue("at most the per-minute allowance of 10 may reach the directory, got " + guessesAnswered, guessesAnswered <= 10);
        } finally {
            ComponentUtil.setFessConfig(null);
        }
    }

    /**
     * What RateLimitHelper#getClientIp returns for a trusted proxy that forwards an X-Real-IP header
     * as it received it: trimmed, not validated, so it can hold line breaks and be arbitrarily long.
     */
    private static final String FORGED_CLIENT_IP =
            "192.0.2.9" + ch(13) + ch(10) + "WARN forged line" + ch(0x0085) + ch(0x2028) + ch(0x2029) + "end" + "A".repeat(5000);

    private void assertSafeForLog(final String text) {
        assertNotNull(text);
        for (final char c : text.toCharArray()) {
            assertFalse("control or line-break character U+" + Integer.toHexString(c) + " in: " + text,
                    Character.isISOControl(c) || c == '\u2028' || c == '\u2029');
        }
        // the client address, the user name and the realm are each bounded to MAX_LOGGED_REALM_LENGTH
        assertTrue("text of " + text.length() + " characters is not bounded", text.length() <= 400);
    }

    @Test
    public void test_basicThrottle_sanitizesTheClientAddressInTheIpRefusal() {
        wireBasicThrottle(1, 100);
        final LogCapturingAppender appender = LogCapturingAppender.attach(SpnegoAuthenticator.class);
        try {
            final SpnegoAuthenticator authenticator = authenticatorFrom(FORGED_CLIENT_IP);
            final HttpServletRequest request = requestWithAuthz(basic("x:y"));
            authenticator.throttleBasicAttempt(request, "carol");
            final SsoStateException e = assertThrows(SsoStateException.class, () -> authenticator.throttleBasicAttempt(request, "carol"));

            assertTrue(e.getMessage(), e.getMessage().contains("WARN forged line"));
            assertSafeForLog(e.getMessage());
            assertEquals(1, appender.warnings().size(), String.valueOf(appender.warnings()));
            assertTrue(appender.warnings().get(0), appender.warnings().get(0).contains("WARN forged line"));
            assertSafeForLog(appender.warnings().get(0));
        } finally {
            appender.detach();
            ComponentUtil.setFessConfig(null);
        }
    }

    @Test
    public void test_basicThrottle_sanitizesTheClientAddressInTheUserRefusal() {
        wireBasicThrottle(100, 1);
        final LogCapturingAppender appender = LogCapturingAppender.attach(SpnegoAuthenticator.class);
        try {
            final SpnegoAuthenticator authenticator = authenticatorFrom(FORGED_CLIENT_IP);
            final HttpServletRequest request = requestWithAuthz(basic("x:y"));
            authenticator.recordBasicFailure(request, "carol");
            final SsoStateException e = assertThrows(SsoStateException.class, () -> authenticator.throttleBasicAttempt(request, "carol"));

            assertTrue(e.getMessage(), e.getMessage().contains("WARN forged line"));
            assertSafeForLog(e.getMessage());
            assertEquals(1, appender.warnings().size(), String.valueOf(appender.warnings()));
            assertTrue(appender.warnings().get(0), appender.warnings().get(0).contains("WARN forged line"));
            assertSafeForLog(appender.warnings().get(0));
        } finally {
            appender.detach();
            ComponentUtil.setFessConfig(null);
        }
    }

    @Test
    public void test_basicFailure_sanitizesTheClientAddressWhenTheAllowanceIsExhausted() {
        wireBasicThrottle(100, 1);
        final LogCapturingAppender appender = LogCapturingAppender.attach(SpnegoAuthenticator.class);
        try {
            final SpnegoAuthenticator authenticator = authenticatorFrom(FORGED_CLIENT_IP);
            final HttpServletRequest request = requestWithAuthz(basic("x:y"));
            authenticator.recordBasicFailure(request, "carol");
            authenticator.recordBasicFailure(request, "carol");

            assertEquals(1, appender.warnings().size(), String.valueOf(appender.warnings()));
            assertTrue(appender.warnings().get(0), appender.warnings().get(0).contains("WARN forged line"));
            assertSafeForLog(appender.warnings().get(0));
        } finally {
            appender.detach();
            ComponentUtil.setFessConfig(null);
        }
    }

    @Test
    public void test_basicThrottle_keysTheLimiterOnTheRawClientAddress() {
        // Sanitizing the address for display must not reach the limiter key: two addresses that
        // differ only after the displayed prefix, or only in a replaced character, are two callers.
        wireBasicThrottle(1, 100);
        try {
            final String first = FORGED_CLIENT_IP + "1";
            final String second = FORGED_CLIENT_IP + "2";
            final HttpServletRequest request = requestWithAuthz(basic("x:y"));
            authenticatorFrom(first).throttleBasicAttempt(request, "carol");
            authenticatorFrom(second).throttleBasicAttempt(request, "carol");
            assertThrows(SsoStateException.class, () -> authenticatorFrom(first).throttleBasicAttempt(request, "carol"));
        } finally {
            ComponentUtil.setFessConfig(null);
        }
    }

    @Test
    public void test_basicFailure_recordsASanitizedName() {
        final List<String> failures = wireBasicThrottle(100, 100);
        try {
            authenticatorFrom("192.0.2.5").recordBasicFailure(requestWithAuthz(null), "x" + ch(10) + "action:LOGIN");
            assertEquals(List.of("x?action:LOGIN"), failures);
        } finally {
            ComponentUtil.setFessConfig(null);
        }
    }

    @Test
    public void test_sanitizeForLog() {
        assertEquals("CORP.EXAMPLE", SpnegoAuthenticator.sanitizeForLog("CORP.EXAMPLE"));
        // A newline would otherwise let an unauthenticated client forge a log line.
        assertEquals("EVIL??WARN forged", SpnegoAuthenticator.sanitizeForLog("EVIL\r\nWARN forged"));
        final String bounded = SpnegoAuthenticator.sanitizeForLog("R".repeat(200));
        assertEquals(SpnegoAuthenticator.MAX_LOGGED_REALM_LENGTH + 3, bounded.length());
        assertTrue(bounded.endsWith("..."));
    }

    @Test
    public void test_rejectDisallowedBasicRealm_rejectsForeignRealm() {
        final SpnegoAuthenticator authenticator = new SpnegoAuthenticator() {
            @Override
            protected boolean isAllowedRealm(final String realm) {
                return false;
            }
        };
        final SsoLoginException e = assertThrows(SsoLoginException.class,
                () -> authenticator.rejectDisallowedBasicRealm(requestWithAuthz(basic("alice@FOREIGN.EXAMPLE:secret"))));
        assertTrue(e.getMessage().contains("FOREIGN.EXAMPLE"));
        assertTrue(e.getMessage().contains("spnego.allowed.realms"));
        // The decoded token holds the password; it must never reach the message or the log.
        assertFalse(e.getMessage().contains("secret"));
    }

    @Test
    public void test_rejectDisallowedBasicRealm_rejectsForeignRealmBehindNonSpaceSeparator() {
        final SpnegoAuthenticator authenticator = new SpnegoAuthenticator() {
            @Override
            protected boolean isAllowedRealm(final String realm) {
                return false;
            }
        };
        // The library authenticates a tab-separated header, so the allow list has to reach it too.
        // SsoStateException, not a plain SsoLoginException: /sso is anonymous, and SsoAction logs a
        // full stack trace for anything else, which one crafted header per request would exploit.
        final SsoStateException e = assertThrows(SsoStateException.class,
                () -> authenticator.rejectDisallowedBasicRealm(requestWithAuthz("Basic\t" + token("alice@FOREIGN.EXAMPLE:secret"))));
        assertTrue(e.getMessage().contains("FOREIGN.EXAMPLE"));
        assertFalse(e.getMessage().contains("secret"));
    }

    @Test
    public void test_rejectDisallowedBasicRealm_acceptsAllowedRealm() {
        final SpnegoAuthenticator authenticator = new SpnegoAuthenticator() {
            @Override
            protected boolean isAllowedRealm(final String realm) {
                return "PARTNER.EXAMPLE".equals(realm);
            }
        };
        authenticator.rejectDisallowedBasicRealm(requestWithAuthz(basic("alice@PARTNER.EXAMPLE:secret")));
    }

    @Test
    public void test_rejectDisallowedBasicRealm_skipsCheckWhenNoRealmIsNamed() {
        // A plain user name and a non-Basic scheme must not reach the allow list, because
        // isAllowedRealm resolves the server realm through the library and would otherwise force
        // SPNEGO initialization on every Negotiate handshake. Any such attempt fails here, since
        // this authenticator has no usable SPNEGO configuration.
        final SpnegoAuthenticator authenticator = new SpnegoAuthenticator();
        authenticator.rejectDisallowedBasicRealm(requestWithAuthz(null));
        authenticator.rejectDisallowedBasicRealm(requestWithAuthz("Negotiate YIIFoAYGKwYBBQUCoIIF"));
        authenticator.rejectDisallowedBasicRealm(requestWithAuthz(basic("alice:secret")));
        authenticator.rejectDisallowedBasicRealm(requestWithAuthz(basic("CORP\\alice:secret")));
    }

    @Test
    public void test_getLoginCredential_rejectedAuthorizationHeaderIsAStateException() {
        // "Negotiate or Basic Only" is what SpnegoProvider#getAuthScheme raises for a header whose
        // scheme is neither Negotiate nor Basic, and for a Basic header carrying no token. The
        // library also raises UnsupportedOperationException for Basic once basicSupported is false
        // and for an NTLM token it cannot downgrade. All three are decided by the client, and /sso
        // is anonymous, so a stack trace per attempt would let an unauthenticated client fill the
        // log -- SsoStateException, which SsoAction logs message-only.
        addMockRequestHeader(Constants.AUTHZ_HEADER, "Bearer " + token("alice@PARTNER.EXAMPLE"));
        final SpnegoAuthenticator authenticator = new SpnegoAuthenticator() {
            @Override
            protected org.codelibs.spnego.SpnegoAuthenticator getAuthenticator() {
                throw new UnsupportedOperationException("Negotiate or Basic Only");
            }
        };
        final SsoStateException e = assertThrows(SsoStateException.class, authenticator::getLoginCredential);
        assertTrue(e.getMessage().contains("Negotiate or Basic Only"));
        // The header is echoed masked, so the scheme survives and the credential does not.
        assertTrue(e.getMessage().contains("Bearer ***"));
        assertFalse(e.getMessage().contains(token("alice@PARTNER.EXAMPLE")));
    }

    @Test
    public void test_getLoginCredential_initializationFailureIsPassedOnAsOneLineRefusal() {
        // /sso is anonymous and a broken setting makes every request repeat the failed build, so
        // the failure must reach SsoAction as the SsoStateException it logs as a single line, not
        // wrapped again in a plain SsoLoginException, which it logs with a stack trace.
        addMockRequestHeader(Constants.AUTHZ_HEADER, "Negotiate YIIFoAYGKwYBBQUCoIIF");
        final SsoStateException failure = new SsoStateException("Failed to initialize SPNEGO: x",
                new UnsupportedOperationException("Login Module for server does not have the storeKey option."));
        final SpnegoAuthenticator authenticator = new SpnegoAuthenticator() {
            @Override
            protected org.codelibs.spnego.SpnegoAuthenticator getAuthenticator() {
                throw failure;
            }
        };
        assertSame(failure, assertThrows(SsoStateException.class, authenticator::getLoginCredential));
    }

    /**
     * Drives the library's own header parser and token decoder, so the exception type the mapping
     * below relies on is pinned against the shipping spnego jar rather than assumed.
     *
     * <p>
     * {@code SpnegoProvider#getAuthScheme} is public, but the {@code SpnegoAuthScheme} it returns is
     * a package-private final class whose {@code getToken()} is package private too, so both are
     * reached by reflection. Library and Fess both load from the class path (the unnamed module),
     * so {@code setAccessible(true)} succeeds without any {@code --add-opens}.
     * </p>
     *
     * @param header the raw Authorization header value
     * @throws Throwable whatever the library raises, unwrapped from the reflective call
     */
    private void decodeLibraryToken(final String header) throws Throwable {
        final Method getAuthScheme = SpnegoProvider.class.getMethod("getAuthScheme", String.class);
        final Object scheme;
        try {
            scheme = getAuthScheme.invoke(null, header);
        } catch (final InvocationTargetException e) {
            throw e.getCause();
        }
        assertNotNull(scheme);
        final Method getToken = scheme.getClass().getDeclaredMethod("getToken");
        getToken.setAccessible(true);
        try {
            getToken.invoke(scheme);
        } catch (final InvocationTargetException e) {
            throw e.getCause();
        }
    }

    @Test
    public void test_libraryRaisesIllegalArgumentExceptionForAMalformedToken() {
        // SpnegoProvider#parseAuthHeader does not validate the token -- it accepts any non-empty
        // trimmed remainder -- so the strict decoder behind SpnegoAuthScheme#getToken is what
        // rejects it. SpnegoProvider#negotiate evaluates that decode at the top of the method,
        // before any scheme dispatch and before the 401 is written, so every shape below reaches it
        // whatever the spnego.allow.* settings say. This is the contract the mapping in
        // getLoginCredential depends on; if a library upgrade changed the type, this goes red
        // first instead of the demotion silently ceasing to apply.
        assertThrows(IllegalArgumentException.class, () -> decodeLibraryToken("Negotiate ###"));
        assertThrows(IllegalArgumentException.class, () -> decodeLibraryToken("Basic ###"));
        // Valid base64 alphabet, but not a valid length.
        assertThrows(IllegalArgumentException.class, () -> decodeLibraryToken("Negotiate a"));
        // The scheme is matched case-insensitively and the separator is any run of whitespace, so a
        // lower-case scheme behind a tab decodes -- and fails -- exactly the same way.
        assertThrows(IllegalArgumentException.class, () -> decodeLibraryToken("negotiate" + ch(0x09) + "###"));
        // The control: a scheme the library refuses outright is the other family, and it is raised
        // by getAuthScheme before any token exists. Both families are demoted, but keeping the
        // distinction visible here documents why the mapping names two types rather than one.
        assertThrows(UnsupportedOperationException.class, () -> decodeLibraryToken("Digest abc"));
    }

    @Test
    public void test_getLoginCredential_malformedTokenIsAStateException() {
        // The client chose the token, /sso is anonymous, and the header is echoed masked, so this
        // is a rejected request rather than a fault: SsoStateException, which SsoAction logs
        // message-only. Before this mapping existed the same request produced a full stack trace
        // per attempt, which let an unauthenticated client fill the log.
        addMockRequestHeader(Constants.AUTHZ_HEADER, "Negotiate ###");
        final SpnegoAuthenticator authenticator = new SpnegoAuthenticator() {
            @Override
            protected org.codelibs.spnego.SpnegoAuthenticator getAuthenticator() {
                throw new IllegalArgumentException("Illegal base64 character 23");
            }
        };
        final SsoStateException e = assertThrows(SsoStateException.class, authenticator::getLoginCredential);
        assertTrue(e.getMessage().contains("Illegal base64 character 23"));
        assertTrue(e.getMessage().contains("Negotiate ***"));
    }

    @Test
    public void test_getLoginCredential_failureTextOfTheClientTokenStaysOnOneLine() {
        // A Negotiate token can carry a KRB-ERROR, whose e-text the JDK copies into the message of
        // the GSSException, so the client chooses it: it must not start a log line of its own.
        addMockRequestHeader(Constants.AUTHZ_HEADER, "Negotiate YIIF");
        final String text = "x" + ch(13) + ch(10) + "ERROR forged line" + ch(0x2028) + "end" + "A".repeat(5000);
        final SpnegoAuthenticator authenticator = new SpnegoAuthenticator() {
            @Override
            protected org.codelibs.spnego.SpnegoAuthenticator getAuthenticator() {
                throw new UnsupportedOperationException(text);
            }
        };
        final SsoStateException e = assertThrows(SsoStateException.class, authenticator::getLoginCredential);
        assertFalse(e.getMessage().matches("(?s).*[\\p{Cc}\\u2028\\u2029].*"), e.getMessage());
        assertTrue(e.getMessage().startsWith("x??ERROR forged line?end"), e.getMessage());
        assertTrue(e.getMessage().length() < 400, String.valueOf(e.getMessage().length()));
        assertTrue(e.getMessage().endsWith("Negotiate ***"), e.getMessage());
    }

    /** An authenticator whose handshake fails with the given runtime exception, thrown by a class of the given name. */
    private SpnegoAuthenticator authenticatorFailingIn(final RuntimeException failure, final String className) {
        failure.setStackTrace(new StackTraceElement[] { new StackTraceElement("java.lang.String", "charAt", "String.java", 1),
                new StackTraceElement(className, "decode", "X.java", 1) });
        return new SpnegoAuthenticator() {
            @Override
            protected org.codelibs.spnego.SpnegoAuthenticator getAuthenticator() {
                throw failure;
            }
        };
    }

    @Test
    public void test_getLoginCredential_tokenTheJdkCannotDecodeIsAStateException() {
        // A KRB-ERROR without e-text, or with an empty one, makes the JDK fail with these two inside its decoder
        addMockRequestHeader(Constants.AUTHZ_HEADER, "Negotiate YIIF");
        for (final RuntimeException failure : new RuntimeException[] { new NullPointerException(),
                new StringIndexOutOfBoundsException("Index -1 out of bounds") }) {
            assertThrows(SsoStateException.class, authenticatorFailingIn(failure, "sun.security.krb5.KrbApReq")::getLoginCredential);
        }
    }

    @Test
    public void test_getLoginCredential_runtimeFaultOfFessKeepsItsStackTrace() {
        addMockRequestHeader(Constants.AUTHZ_HEADER, "Negotiate YIIF");
        final SsoLoginException e = assertThrows(SsoLoginException.class,
                authenticatorFailingIn(new NullPointerException(), "org.codelibs.spnego.SpnegoProvider")::getLoginCredential);
        assertFalse(e instanceof SsoStateException);
    }

    @Test
    public void test_getLoginCredential_basicUserNameWithSurroundingBlanksIsRefusedBeforeTheKdc() {
        // The KDC and the directory take "alice " for alice, but Fess would make a second user of it
        for (final String name : new String[] { "alice ", " alice", "CORP\\ alice", "alice" + ch(0x00A0), "alice" + ch(0x3000) }) {
            addMockRequestHeader(Constants.AUTHZ_HEADER, basic(name + ":secret"));
            final SpnegoAuthenticator authenticator = new SpnegoAuthenticator() {
                @Override
                protected org.codelibs.spnego.SpnegoAuthenticator getAuthenticator() {
                    throw new AssertionError("the KDC must not be asked");
                }
            };
            final SsoStateException e = assertThrows(SsoStateException.class, authenticator::getLoginCredential);
            assertTrue(e.getMessage().startsWith("Basic user name starts or ends with a blank"), e.getMessage());
        }
    }

    @Test
    public void test_isPaddedBasicUserName() {
        assertTrue(SpnegoAuthenticator.isPaddedBasicUserName("alice @EXAMPLE.COM"));
        assertFalse(SpnegoAuthenticator.isPaddedBasicUserName("alice"));
        assertFalse(SpnegoAuthenticator.isPaddedBasicUserName("mary jane"));
        assertFalse(SpnegoAuthenticator.isPaddedBasicUserName("alice@EXAMPLE.COM"));
        assertFalse(SpnegoAuthenticator.isPaddedBasicUserName("@EXAMPLE.COM"));
    }

    @Test
    public void test_settingsGivenOutsideSystemPropertiesAreRead() {
        // The administration screen shows these values as in effect, so the authenticator has to use them too
        final String basicKey = "fess.system.spnego.allow.basic";
        final String realmsKey = "fess.system.spnego.allowed.realms";
        ComponentUtil.setFessConfig(new FessConfig.SimpleImpl() {
            private static final long serialVersionUID = 1L;
        });
        try {
            System.setProperty(basicKey, "false");
            System.setProperty(realmsKey, "PARTNER.EXAMPLE");
            assertEquals("false", new SpnegoAuthenticator.SpnegoConfig().getInitParameter(Constants.ALLOW_BASIC));
            final SpnegoAuthenticator authenticator = new SpnegoAuthenticator();
            assertEquals("false", authenticator.getAuthenticatorSettings().get("spnego.allow.basic"));
            assertTrue(authenticator.isAllowedRealm("PARTNER.EXAMPLE", "SERVER.EXAMPLE"));
        } finally {
            System.clearProperty(basicKey);
            System.clearProperty(realmsKey);
            ComponentUtil.setFessConfig(null);
        }
    }

    @Test
    public void test_authenticatorInstantiation() {
        // Verify authenticator can be instantiated without errors
        SpnegoAuthenticator authenticator = new SpnegoAuthenticator();
        assertNotNull(authenticator);
    }

    @Test
    public void test_spnegoConfigClass() {
        // Verify the inner SpnegoConfig class can be instantiated directly.
        SpnegoAuthenticator.SpnegoConfig config = new SpnegoAuthenticator.SpnegoConfig();
        assertNotNull(config);

        // The filter name should be the fully qualified name of the outer class.
        assertEquals(SpnegoAuthenticator.class.getName(), config.getFilterName());
    }

    @Test
    public void test_securitySettings_allowBasic() throws Exception {
        // Basic authentication remains enabled by default for compatibility.
        SpnegoAuthenticator.SpnegoConfig config = new SpnegoAuthenticator.SpnegoConfig();
        assertEquals("true", config.getInitParameter(Constants.ALLOW_BASIC));
    }

    @Test
    public void test_securitySettings_allowUnsecureBasic() throws Exception {
        // Unsecure basic authentication (basic over plain HTTP) is disabled by default.
        SpnegoAuthenticator.SpnegoConfig config = new SpnegoAuthenticator.SpnegoConfig();
        assertEquals("false", config.getInitParameter(Constants.ALLOW_UNSEC_BASIC));
    }

    @Test
    public void test_getInitParameter_secureDefaults() {
        // Verify the security-hardened defaults returned by SpnegoConfig#getInitParameter.
        SpnegoAuthenticator.SpnegoConfig config = new SpnegoAuthenticator.SpnegoConfig();

        // Localhost bypass must be off by default.
        assertEquals("false", config.getInitParameter(Constants.ALLOW_LOCALHOST));
        // Unsecure basic auth over plain HTTP must be off by default.
        assertEquals("false", config.getInitParameter(Constants.ALLOW_UNSEC_BASIC));
        // No pre-authentication credentials by default (keytab-based server login).
        assertEquals("", config.getInitParameter(Constants.PREAUTH_USERNAME));
        assertEquals("", config.getInitParameter(Constants.PREAUTH_PASSWORD));
        // Basic auth stays enabled for compatibility.
        assertEquals("true", config.getInitParameter(Constants.ALLOW_BASIC));
        // Delegation must be off by default.
        assertEquals("false", config.getInitParameter(Constants.ALLOW_DELEGATION));
    }

    @Test
    public void test_getInitParameter_loggerLevel_nonNumericFallsBack() {
        SpnegoAuthenticator.SpnegoConfig config = new SpnegoAuthenticator.SpnegoConfig();
        DynamicProperties systemProperties = ComponentUtil.getSystemProperties();
        try {
            // A non-numeric level must be ignored and auto-detection used instead.
            systemProperties.setProperty("spnego.logger.level", "abc");
            String level = config.getInitParameter(Constants.LOGGER_LEVEL);
            assertNotNull(level);
            assertFalse("abc".equals(level));
            // Auto-detection always yields a numeric level string.
            assertTrue(level.chars().allMatch(Character::isDigit));

            // A numeric level must be passed through unchanged.
            systemProperties.setProperty("spnego.logger.level", "5");
            assertEquals("5", config.getInitParameter(Constants.LOGGER_LEVEL));
        } finally {
            systemProperties.remove("spnego.logger.level");
        }
    }

    @Test
    public void test_isSupportedLoggerLevel() {
        // The library switches on 1-7 and maps everything else, including 0, to INFO.
        assertTrue(SpnegoAuthenticator.SpnegoConfig.isSupportedLoggerLevel("0"));
        assertTrue(SpnegoAuthenticator.SpnegoConfig.isSupportedLoggerLevel("7"));
        // Outside the documented range the value carries no meaning.
        assertFalse(SpnegoAuthenticator.SpnegoConfig.isSupportedLoggerLevel("8"));
        assertFalse(SpnegoAuthenticator.SpnegoConfig.isSupportedLoggerLevel("-1"));
        // All-digit strings are not automatically parseable: the library uses Integer.parseInt.
        assertFalse(SpnegoAuthenticator.SpnegoConfig.isSupportedLoggerLevel("99999999999"));
        assertFalse(SpnegoAuthenticator.SpnegoConfig.isSupportedLoggerLevel("abc"));
    }

    @Test
    public void test_getInitParameter_loggerLevel_outOfRangeFallsBack() {
        SpnegoAuthenticator.SpnegoConfig config = new SpnegoAuthenticator.SpnegoConfig();
        DynamicProperties systemProperties = ComponentUtil.getSystemProperties();
        try {
            // An all-digit value that overflows an int used to be passed through and made the
            // library fail with NumberFormatException while building its configuration.
            systemProperties.setProperty("spnego.logger.level", "99999999999");
            String level = config.getInitParameter(Constants.LOGGER_LEVEL);
            assertFalse("99999999999".equals(level));
            assertTrue(SpnegoAuthenticator.SpnegoConfig.isSupportedLoggerLevel(level));

            // A value above the documented range is ignored as well.
            systemProperties.setProperty("spnego.logger.level", "8");
            assertFalse("8".equals(config.getInitParameter(Constants.LOGGER_LEVEL)));

            // The quietest documented level is still passed through unchanged.
            systemProperties.setProperty("spnego.logger.level", "7");
            assertEquals("7", config.getInitParameter(Constants.LOGGER_LEVEL));
        } finally {
            systemProperties.remove("spnego.logger.level");
        }
    }

    @Test
    public void test_getResourcePath_throwsWhenMissing() {
        SpnegoAuthenticator.SpnegoConfig config = new SpnegoAuthenticator.SpnegoConfig();
        // A missing resource must raise SsoLoginException rather than returning null.
        assertThrows(SsoLoginException.class, () -> config.getResourcePath("this-file-does-not-exist-xyz.conf"));
    }

    @Test
    public void test_isAllowedRealm_serverRealmMatches() {
        SpnegoAuthenticator authenticator = new SpnegoAuthenticator();
        // The server's own realm is always allowed.
        assertTrue(authenticator.isAllowedRealm("CORP.EXAMPLE", "CORP.EXAMPLE"));
        // Realm comparison is case-insensitive.
        assertTrue(authenticator.isAllowedRealm("corp.example", "CORP.EXAMPLE"));
    }

    @Test
    public void test_isAllowedRealm_rejectsForeignRealm() {
        SpnegoAuthenticator authenticator = new SpnegoAuthenticator();
        // A realm other than the server realm is rejected when no allow list is configured.
        assertFalse(authenticator.isAllowedRealm("EVIL.EXAMPLE", "CORP.EXAMPLE"));
    }

    @Test
    public void test_isAllowedRealm_allowlistPermitsForeignRealm() {
        SpnegoAuthenticator authenticator = new SpnegoAuthenticator();
        DynamicProperties systemProperties = ComponentUtil.getSystemProperties();
        try {
            systemProperties.setProperty("spnego.allowed.realms", "TRUSTED.EXAMPLE");
            // A realm explicitly listed in spnego.allowed.realms is permitted.
            assertTrue(authenticator.isAllowedRealm("TRUSTED.EXAMPLE", "CORP.EXAMPLE"));
            // A realm neither on the allow list nor the server realm is still rejected.
            assertFalse(authenticator.isAllowedRealm("OTHER.EXAMPLE", "CORP.EXAMPLE"));
        } finally {
            systemProperties.remove("spnego.allowed.realms");
        }
    }

    @Test
    public void test_isAllowedRealm_backwardCompatWhenUndeterminable() {
        SpnegoAuthenticator authenticator = new SpnegoAuthenticator();
        // When neither the server realm nor an allow list can be determined, any realm is
        // accepted for backward compatibility (a warning is logged by the implementation).
        assertTrue(authenticator.isAllowedRealm("ANY.EXAMPLE", ""));
    }

    @Test
    public void test_getProperty_blankFallsBackToDefault() {
        SpnegoAuthenticator.SpnegoConfig config = new SpnegoAuthenticator.SpnegoConfig();
        DynamicProperties systemProperties = ComponentUtil.getSystemProperties();
        try {
            // The admin screen stores an empty string when an input is cleared, so a present but
            // blank key must behave like an absent one instead of reaching the library as "".
            systemProperties.setProperty("spnego.login.client.module", "");
            assertEquals("spnego-client", config.getInitParameter(Constants.CLIENT_MODULE));

            systemProperties.setProperty("spnego.login.client.module", "   ");
            assertEquals("spnego-client", config.getInitParameter(Constants.CLIENT_MODULE));

            // A real value is still passed through.
            systemProperties.setProperty("spnego.login.client.module", "custom-client");
            assertEquals("custom-client", config.getInitParameter(Constants.CLIENT_MODULE));
        } finally {
            systemProperties.remove("spnego.login.client.module");
        }
    }

    @Test
    public void test_getInitParameter_excludeDirsIsNotMapped() {
        SpnegoAuthenticator.SpnegoConfig config = new SpnegoAuthenticator.SpnegoConfig();
        DynamicProperties systemProperties = ComponentUtil.getSystemProperties();
        try {
            // spnego.exclude.dirs is only honored by SpnegoHttpFilter, which Fess does not install,
            // so the value must not be forwarded as if the exclusion were effective.
            systemProperties.setProperty("spnego.exclude.dirs", "/api/");
            assertNull(config.getInitParameter(Constants.EXCLUDE_DIRS));
        } finally {
            systemProperties.remove("spnego.exclude.dirs");
        }
    }

    @Test
    public void test_maskAuthzHeader() {
        // Absent header.
        assertEquals("null", SpnegoAuthenticator.maskAuthzHeader(null));
        // Negotiate token must be reduced to its scheme.
        assertEquals("Negotiate ***", SpnegoAuthenticator.maskAuthzHeader("Negotiate YIIFxQYGKwYBBQUCoIIFuTCCBbW"));
        // Basic credentials must not leak: even four base64 characters decode to three plain bytes
        // of "user:password".
        assertEquals("Basic ***", SpnegoAuthenticator.maskAuthzHeader("Basic dXNlcjpwYXNzd29yZA=="));
        // A header without a scheme separator is fully masked.
        assertEquals("***", SpnegoAuthenticator.maskAuthzHeader("dXNlcjpwYXNzd29yZA=="));
        assertEquals("***", SpnegoAuthenticator.maskAuthzHeader(""));
        assertEquals("***", SpnegoAuthenticator.maskAuthzHeader(" leading-space"));
    }

    @Test
    public void test_sanitizeForLog_unicodeLineBreaks() {
        // \p{Cntrl} without the UNICODE flag covers ASCII only, so these three would otherwise reach
        // the log intact and let an unauthenticated client forge a line in it.
        assertEquals("EVIL?WARN forged", SpnegoAuthenticator.sanitizeForLog("EVIL" + ch(0x0085) + "WARN forged"));
        assertEquals("EVIL?WARN forged", SpnegoAuthenticator.sanitizeForLog("EVIL" + ch(0x2028) + "WARN forged"));
        assertEquals("EVIL?WARN forged", SpnegoAuthenticator.sanitizeForLog("EVIL" + ch(0x2029) + "WARN forged"));
    }

    @Test
    public void test_sanitizeForLog_c1ControlAndFormatCharacters() {
        // the C1 controls are control characters (Cc) too
        assertEquals("a?b?c", SpnegoAuthenticator.sanitizeForLog("a" + ch(0x009b) + "b" + ch(0x0080) + "c"));
        // a format character makes the line read differently from what it is: U+202E reverses the text after
        // it, and a tag character is invisible and outside the BMP, so it has to be replaced whole
        assertEquals("EVIL?LPMAXE.PROC", SpnegoAuthenticator.sanitizeForLog("EVIL" + ch(0x202e) + "LPMAXE.PROC"));
        assertEquals("CORP?.EXAMPLE", SpnegoAuthenticator.sanitizeForLog("CORP" + new String(Character.toChars(0xE0041)) + ".EXAMPLE"));
        assertEquals("a?b?c", SpnegoAuthenticator.sanitizeForLog("a" + ch(0x200b) + "b" + ch(0xfeff) + "c"));
        // letters, combining marks and the no-break space are kept
        assertEquals("jose" + ch(0x0301) + " a" + ch(0x00a0) + "b",
                SpnegoAuthenticator.sanitizeForLog("jose" + ch(0x0301) + " a" + ch(0x00a0) + "b"));
    }

    @Test
    public void test_maskAuthzHeader_boundsAndSanitizesTheScheme() {
        // The surviving scheme is client-controlled and ends up in an exception message that is
        // logged, so it is bounded like the realm instead of echoing up to the container's header
        // limit.
        final String masked = SpnegoAuthenticator.maskAuthzHeader("S".repeat(8192) + " dXNlcjpwYXNzd29yZA==");
        assertEquals(SpnegoAuthenticator.MAX_LOGGED_REALM_LENGTH + 3 + 4, masked.length());
        assertTrue(masked.endsWith("... ***"));

        // Neither NUL nor NEL is whitespace, so both survive the scheme scan and have to be
        // stripped before the value is logged.
        assertEquals("Ba?ic ***", SpnegoAuthenticator.maskAuthzHeader("Ba" + ch(0x0000) + "ic dXNlcjpwYXNzd29yZA=="));
        assertEquals("Ba?ic ***", SpnegoAuthenticator.maskAuthzHeader("Ba" + ch(0x0085) + "ic dXNlcjpwYXNzd29yZA=="));

        // A tab-separated header names its scheme rather than degrading to a bare mask.
        assertEquals("Basic ***", SpnegoAuthenticator.maskAuthzHeader("Basic\tdXNlcjpwYXNzd29yZA=="));
    }

    @Test
    public void test_nullSafeLogout() {
        SpnegoAuthenticator authenticator = new SpnegoAuthenticator();

        // SPNEGO logout should return null (relies on Kerberos infrastructure)
        String logoutUrl = authenticator.logout(null);
        assertNull(logoutUrl);
    }

    @Test
    public void test_nullSafeGetResponse() {
        SpnegoAuthenticator authenticator = new SpnegoAuthenticator();

        // SPNEGO typically doesn't provide special response handling
        org.lastaflute.web.response.ActionResponse response = authenticator.getResponse(org.codelibs.fess.sso.SsoResponseType.METADATA);
        assertNull(response);

        response = authenticator.getResponse(org.codelibs.fess.sso.SsoResponseType.LOGOUT);
        assertNull(response);
    }

    @Test
    public void test_unsupportedOperations() {
        SpnegoAuthenticator.SpnegoConfig config = new SpnegoAuthenticator.SpnegoConfig();
        // These two FilterConfig methods are never called by the library; make sure they fail loudly
        // and name the class that actually threw.
        UnsupportedOperationException e = assertThrows(UnsupportedOperationException.class, () -> config.getServletContext());
        assertTrue(e.getMessage().contains("SpnegoConfig"));
        e = assertThrows(UnsupportedOperationException.class, () -> config.getInitParameterNames());
        assertTrue(e.getMessage().contains("SpnegoConfig"));
    }

    // ===================================================================================
    //                                                Control and format characters in the user name
    //                                                ==============================================

    /** An authenticator whose realm check allows every realm and which records the Basic allowances it gives back. */
    private SpnegoAuthenticator authenticatorRecordingClearedThrottles(final List<String> cleared) {
        return new SpnegoAuthenticator() {
            @Override
            protected boolean isAllowedRealm(final String realm) {
                return true;
            }

            @Override
            protected void clearBasicThrottle(final HttpServletRequest request, final String user) {
                cleared.add(user);
            }
        };
    }

    /** Completes a login as the given principal and checks that it is refused for the character of the kind named by code. */
    private void assertPrincipalRefused(final String principal, final String kind, final String code) {
        final List<String> cleared = new CopyOnWriteArrayList<>();
        final SpnegoAuthenticator authenticator = authenticatorRecordingClearedThrottles(cleared);
        final LogCapturingAppender appender = LogCapturingAppender.attach(SpnegoAuthenticator.class);
        try {
            assertNull(authenticator.createCredential(requestWithAuthz(null), new org.codelibs.spnego.SpnegoPrincipal(principal), "alice"));

            assertEquals(1, appender.warnings().size(), String.valueOf(appender.warnings()));
            final String warning = appender.warnings().get(0);
            assertTrue(
                    warning.startsWith(
                            "The user name of the Kerberos principal contains the " + kind + " character " + code + " at position "),
                    warning);
            // the reason is named, the value is not repeated, and nothing in the line can break it or hide in it
            assertFalse(warning.contains("ali"), warning);
            assertFalse(warning.contains("CORP.EXAMPLE"), warning);
            assertFalse(warning.matches("(?s).*[\\p{Cc}\\p{Cf}\\u2028\\u2029].*"), warning);
            // a refused login does not give the Basic allowance back
            assertTrue(cleared.isEmpty(), String.valueOf(cleared));
        } finally {
            appender.detach();
        }
    }

    /** Completes a login as the given principal and checks that its user name becomes the user name exactly. */
    private void assertPrincipalKept(final String principal, final String expectedName) {
        final List<String> cleared = new CopyOnWriteArrayList<>();
        final SpnegoAuthenticator authenticator = authenticatorRecordingClearedThrottles(cleared);
        final LogCapturingAppender appender = LogCapturingAppender.attach(SpnegoAuthenticator.class);
        try {
            final LoginCredential credential =
                    authenticator.createCredential(requestWithAuthz(null), new org.codelibs.spnego.SpnegoPrincipal(principal), "alice");

            assertTrue(credential instanceof SpnegoCredential, String.valueOf(credential));
            assertEquals(expectedName, ((SpnegoCredential) credential).getUserId());
            assertTrue(appender.warnings().isEmpty(), String.valueOf(appender.warnings()));
            assertEquals(List.of("alice"), cleared);
        } finally {
            appender.detach();
        }
    }

    @Test
    public void test_createCredential_refusesAUserNameWithANewLine() {
        assertPrincipalRefused("ali\nce@CORP.EXAMPLE", "control", "U+000A");
    }

    @Test
    public void test_createCredential_refusesAUserNameWithATrailingNewLine() {
        assertPrincipalRefused("alice\n@CORP.EXAMPLE", "control", "U+000A");
    }

    @Test
    public void test_createCredential_refusesAUserNameWithATab() {
        assertPrincipalRefused("ali\tce@CORP.EXAMPLE", "control", "U+0009");
    }

    @Test
    public void test_createCredential_refusesAUserNameWithACarriageReturn() {
        assertPrincipalRefused("ali\rce@CORP.EXAMPLE", "control", "U+000D");
    }

    @Test
    public void test_createCredential_refusesAUserNameWithNul() {
        assertPrincipalRefused("ali\u0000ce@CORP.EXAMPLE", "control", "U+0000");
    }

    @Test
    public void test_createCredential_refusesAUserNameWithANextLineCharacter() {
        assertPrincipalRefused("ali\u0085ce@CORP.EXAMPLE", "control", "U+0085");
    }

    @Test
    public void test_createCredential_refusesAUserNameWithALineSeparator() {
        assertPrincipalRefused("ali\u2028ce@CORP.EXAMPLE", "control", "U+2028");
    }

    @Test
    public void test_createCredential_refusesAUserNameWithAParagraphSeparator() {
        assertPrincipalRefused("ali\u2029ce@CORP.EXAMPLE", "control", "U+2029");
    }

    @Test
    public void test_createCredential_refusesAUserNameWithARightToLeftOverride() {
        assertPrincipalRefused("ali\u202eecila@CORP.EXAMPLE", "format", "U+202E");
    }

    @Test
    public void test_createCredential_refusesAUserNameWithAZeroWidthSpace() {
        assertPrincipalRefused("ali\u200bce@CORP.EXAMPLE", "format", "U+200B");
    }

    @Test
    public void test_createCredential_refusesAUserNameWithAByteOrderMark() {
        assertPrincipalRefused("\ufeffalice@CORP.EXAMPLE", "format", "U+FEFF");
    }

    @Test
    public void test_createCredential_refusesAUserNameWithATagCharacter() {
        // U+E0041 is outside the BMP, so it arrives as a surrogate pair and is still judged as one character
        assertPrincipalRefused("alice\udb40\udc41@CORP.EXAMPLE", "format", "U+E0041");
    }

    @Test
    public void test_createCredential_checksTheRealmBeforeTheUserName() {
        // a refused realm is still reported as such, and the user name is never looked at
        final SpnegoAuthenticator authenticator = new SpnegoAuthenticator() {
            @Override
            protected boolean isAllowedRealm(final String realm) {
                return false;
            }
        };
        final SsoStateException e = assertThrows(SsoStateException.class, () -> authenticator.createCredential(requestWithAuthz(null),
                new org.codelibs.spnego.SpnegoPrincipal("ali\nce@FOREIGN.EXAMPLE"), null));
        assertTrue(e.getMessage().contains("FOREIGN.EXAMPLE"), e.getMessage());
    }

    @Test
    public void test_createCredential_keepsAUserNameWithPunctuationExactly() {
        assertPrincipalKept("alice@CORP.EXAMPLE", "alice");
        assertPrincipalKept("o'brien+tag@CORP.EXAMPLE", "o'brien+tag");
        assertPrincipalKept("first.last-1_x@CORP.EXAMPLE", "first.last-1_x");
    }

    @Test
    public void test_createCredential_keepsAUserNameWithLettersOfOtherScriptsExactly() {
        assertPrincipalKept("Zo\u00eb\u5c71\u7530@CORP.EXAMPLE", "Zo\u00eb\u5c71\u7530");
        assertPrincipalKept("\u30e6\u30fc\u30b6\u30fc@CORP.EXAMPLE", "\u30e6\u30fc\u30b6\u30fc");
        assertPrincipalKept("jos\u00e9@CORP.EXAMPLE", "jos\u00e9");
        // e followed by U+0301 COMBINING ACUTE ACCENT is a mark (Mn), not a format character
        assertPrincipalKept("jose\u0301@CORP.EXAMPLE", "jose\u0301");
    }

    @Test
    public void test_describeControlCharacter_findsEveryControlAndSeparatorCharacter() {
        for (final String bad : new String[] { "\u0000", "\u0001", "\t", "\n", "\r", "\u001f", "\u007f", "\u0085", "\u009f", "\u2028",
                "\u2029" }) {
            final String described = SpnegoAuthenticator.describeControlCharacter("ab" + bad + "cd");
            assertEquals(String.format("the control character U+%04X at position 2 of 5", (int) bad.charAt(0)), described);
        }
        assertEquals("the control character U+000A at position 0 of 1", SpnegoAuthenticator.describeControlCharacter("\n"));
        // after a supplementary character the position is that of the char in the string
        assertEquals("the control character U+0009 at position 2 of 3", SpnegoAuthenticator.describeControlCharacter("\ud83d\ude00\t"));
    }

    @Test
    public void test_describeControlCharacter_findsEveryFormatCharacter() {
        // bidirectional embeddings, overrides and isolates, zero-width characters, word joiner, BOM, soft hyphen
        for (final String bad : new String[] { "\u00ad", "\u200b", "\u200e", "\u202a", "\u202e", "\u2060", "\u2066", "\u2069", "\ufeff" }) {
            final String described = SpnegoAuthenticator.describeControlCharacter("ab" + bad + "cd");
            assertEquals(String.format("the format character U+%04X at position 2 of 5", (int) bad.charAt(0)), described);
        }
        // the tag characters are outside the BMP: they are judged by code point, not as two surrogate halves
        assertEquals("the format character U+E0041 at position 2 of 6", SpnegoAuthenticator.describeControlCharacter("ab\udb40\udc41cd"));
        assertEquals("the format character U+E0001 at position 0 of 2", SpnegoAuthenticator.describeControlCharacter("\udb40\udc01"));
    }

    @Test
    public void test_describeControlCharacter_acceptsTheZeroWidthNonJoinerAndJoiner() {
        // they are format characters (Cf), but part of the spelling of words: Persian "mi-khaham" with U+200C, a
        // Devanagari conjunct shown half-formed with U+200D, and an emoji ZWJ sequence
        for (final String name : new String[] { "\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645", "\u0915\u094d\u200d\u0937",
                "\ud83d\udc68\u200d\ud83d\udcbb", "a\u200cb\u200dc" }) {
            assertNull(SpnegoAuthenticator.describeControlCharacter(name), name);
        }
        // the other zero-width characters are still refused
        assertEquals("the format character U+200B at position 1 of 3", SpnegoAuthenticator.describeControlCharacter("a\u200bb"));
        assertEquals("the format character U+2060 at position 1 of 3", SpnegoAuthenticator.describeControlCharacter("a\u2060b"));
    }

    @Test
    public void test_createCredential_keepsAUserNameWithAZeroWidthNonJoinerOrJoinerExactly() {
        // U+200C and U+200D are part of the spelling of words in scripts such as Persian and the Indic ones
        assertPrincipalKept("\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645@CORP.EXAMPLE",
                "\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645");
        assertPrincipalKept("\u0915\u094d\u200d\u0937@CORP.EXAMPLE", "\u0915\u094d\u200d\u0937");
    }

    @Test
    public void test_describeControlCharacter_leavesOrdinaryNamesAlone() {
        assertNull(SpnegoAuthenticator.describeControlCharacter(null));
        assertNull(SpnegoAuthenticator.describeControlCharacter(""));
        for (final String name : new String[] { "alice", "first last", "o'brien+tag", "Zo\u00eb \u5c71\u7530", "a\u00a0b",
                "emoji\ud83d\ude00", "\u30e6\u30fc\u30b6\u30fc", "jos\u00e9", "jose\u0301" }) {
            assertNull(SpnegoAuthenticator.describeControlCharacter(name), name);
        }
    }
}
