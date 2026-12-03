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

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.codelibs.core.io.ResourceUtil;
import org.codelibs.core.lang.StringUtil;
import org.codelibs.core.misc.DynamicProperties;
import org.codelibs.fess.api.v2.handlers.LoginRateLimiter;
import org.codelibs.fess.app.web.base.login.ActionResponseCredential;
import org.codelibs.fess.app.web.base.login.FessLoginAssist.LoginCredentialResolver;
import org.codelibs.fess.exception.SsoLoginException;
import org.codelibs.fess.exception.SsoStateException;
import org.codelibs.fess.mylasta.direction.FessConfig;
import org.codelibs.fess.sso.SsoAuthenticator;
import org.codelibs.fess.util.ComponentUtil;
import org.codelibs.spnego.SpnegoFilterConfig;
import org.codelibs.spnego.SpnegoHttpFilter.Constants;
import org.codelibs.spnego.SpnegoHttpServletResponse;
import org.codelibs.spnego.SpnegoPrincipal;
import org.dbflute.optional.OptionalEntity;
import org.dbflute.optional.OptionalThing;
import org.ietf.jgss.GSSException;
import org.lastaflute.web.login.credential.LoginCredential;
import org.lastaflute.web.servlet.filter.RequestLoggingFilter;
import org.lastaflute.web.util.LaRequestUtil;
import org.lastaflute.web.util.LaResponseUtil;

import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import jakarta.servlet.FilterConfig;
import jakarta.servlet.ServletContext;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * SPNEGO (Security Provider Negotiation Protocol) authenticator implementation.
 *
 * This class provides Single Sign-On (SSO) authentication using the SPNEGO protocol,
 * which is commonly used for Kerberos-based authentication in Windows environments.
 * It handles the negotiation between client and server to establish a secure
 * authentication context without requiring users to explicitly enter credentials.
 *
 * The authenticator supports various configuration options including delegation,
 * basic authentication fallback, and localhost authentication bypass.
 */
public class SpnegoAuthenticator implements SsoAuthenticator {

    /** Logger for this class. */
    private static final Logger logger = LogManager.getLogger(SpnegoAuthenticator.class);

    /** Configuration key for enabling delegation in SPNEGO authentication. */
    protected static final String SPNEGO_ALLOW_DELEGATION = "spnego.allow.delegation";

    /** Configuration key for the comma-separated list of additionally allowed Kerberos realms. */
    protected static final String SPNEGO_ALLOWED_REALMS = "spnego.allowed.realms";

    /** Configuration key for allowing localhost authentication bypass. */
    protected static final String SPNEGO_ALLOW_LOCALHOST = "spnego.allow.localhost";

    /** Configuration key for prompting NTLM authentication. */
    protected static final String SPNEGO_PROMPT_NTLM = "spnego.prompt.ntlm";

    /** Configuration key for allowing unsecure basic authentication. */
    protected static final String SPNEGO_ALLOW_UNSECURE_BASIC = "spnego.allow.unsecure.basic";

    /** Configuration key for allowing basic authentication. */
    protected static final String SPNEGO_ALLOW_BASIC = "spnego.allow.basic";

    /** Configuration key for pre-authentication password. */
    protected static final String SPNEGO_PREAUTH_PASSWORD = "spnego.preauth.password";

    /** Configuration key for pre-authentication username. */
    protected static final String SPNEGO_PREAUTH_USERNAME = "spnego.preauth.username";

    /** Configuration key for login server module name. */
    protected static final String SPNEGO_LOGIN_SERVER_MODULE = "spnego.login.server.module";

    /** Configuration key for login client module name. */
    protected static final String SPNEGO_LOGIN_CLIENT_MODULE = "spnego.login.client.module";

    /** Configuration key for Kerberos configuration file path. */
    protected static final String SPNEGO_KRB5_CONF = "spnego.krb5.conf";

    /** Configuration key for login configuration file path. */
    protected static final String SPNEGO_LOGIN_CONF = "spnego.login.conf";

    /** Configuration key for SPNEGO logger level. */
    protected static final String SPNEGO_LOGGER_LEVEL = "spnego.logger.level";

    /**
     * The keys the library authenticator is built from. A change to any of them rebuilds it;
     * {@value #SPNEGO_ALLOWED_REALMS} is not listed because it is read on every login.
     */
    protected static final List<String> AUTHENTICATOR_SETTING_KEYS = List.of(SPNEGO_KRB5_CONF, SPNEGO_LOGIN_CONF,
            SPNEGO_LOGIN_CLIENT_MODULE, SPNEGO_LOGIN_SERVER_MODULE, SPNEGO_PREAUTH_USERNAME, SPNEGO_PREAUTH_PASSWORD, SPNEGO_ALLOW_BASIC,
            SPNEGO_ALLOW_UNSECURE_BASIC, SPNEGO_PROMPT_NTLM, SPNEGO_ALLOW_LOCALHOST, SPNEGO_ALLOW_DELEGATION, SPNEGO_LOGGER_LEVEL);

    /** Upper bound on the length of a client-supplied value embedded in a log message. */
    protected static final int MAX_LOGGED_REALM_LENGTH = 64;

    /** Upper bound on the length of the initialization failure message written to the log. */
    protected static final int MAX_LOGGED_FAILURE_LENGTH = 200;

    /** The longest Basic user name that is throttled rather than refused, as POST /api/v2/auth/login allows. */
    protected static final int MAX_BASIC_USER_LENGTH = 100;

    /**
     * Characters that must not be copied verbatim into a log message: the Unicode control characters
     * ({@code Cc}, the C1 range and {@code U+0085} included; {@code \p{Cntrl}} would be ASCII-only), the
     * line and paragraph separators a log viewer still renders as a new line, and the format characters
     * ({@code Cf}: bidirectional overrides, zero-width characters, tag characters) that make a value read
     * differently from what it is. The pattern matches code points, so a supplementary character is
     * replaced whole.
     */
    private static final Pattern LOG_UNSAFE_PATTERN = Pattern.compile("[\\p{Cc}\\p{Cf}\\u2028\\u2029]");

    /** The underlying SPNEGO authenticator instance. */
    protected volatile org.codelibs.spnego.SpnegoAuthenticator authenticator = null;

    /**
     * The settings {@link #authenticator} was built from. It is written before
     * {@link #authenticator} and read before it, so a reader that sees these settings sees the
     * matching authenticator or a newer one.
     */
    protected volatile Map<String, String> authenticatorSettings = null;

    /**
     * Constructs a new SPNEGO authenticator.
     */
    public SpnegoAuthenticator() {
        // do nothing
    }

    /**
     * Initializes the SPNEGO authenticator and registers it with the SSO manager.
     * This method is called automatically after dependency injection is complete.
     */
    @PostConstruct
    public void init() {
        if (logger.isDebugEnabled()) {
            logger.debug("Initializing {}", this.getClass().getSimpleName());
        }
        ComponentUtil.getSsoManager().register(this);
    }

    /**
     * Releases the SPNEGO server credentials and login context on shutdown.
     */
    @PreDestroy
    public synchronized void destroy() {
        if (authenticator != null) {
            try {
                disposeAuthenticator(authenticator);
            } finally {
                authenticator = null;
                authenticatorSettings = null;
            }
        }
    }

    /**
     * Gets the SPNEGO authenticator, building it on first use and rebuilding it whenever one of
     * the {@link #AUTHENTICATOR_SETTING_KEYS} has changed since it was built.
     *
     * The settings are read from the system properties on every call, which reload
     * {@code system.properties} when the file changes, so a save on the administration screen or a
     * hand edit of the file takes effect on the next login without a restart. The old authenticator
     * is disposed of once the settings change, so a handshake still running on it may fail and has
     * to be retried by the client. A rebuild that fails leaves no authenticator behind: the old
     * one no longer matches the settings, and the JVM-wide Kerberos and JAAS configuration it
     * depends on now points at the new files. The next login tries again. The failure is thrown as
     * a {@link SsoStateException}, which the caller logs as one line: every anonymous request to
     * the SSO endpoint repeats the attempt while the settings stay broken, so a stack trace per
     * request would let a client fill the log. The stack trace is logged at debug level.
     *
     * Only the keys are compared. A change to the content of krb5.conf, the login configuration or
     * a keytab that leaves every key as it was is not detected and still needs a restart.
     *
     * @return The configured SPNEGO authenticator instance
     * @throws SsoStateException if SPNEGO initialization fails
     */
    protected org.codelibs.spnego.SpnegoAuthenticator getAuthenticator() {
        final Map<String, String> settings = getAuthenticatorSettings();
        // Settings first: see authenticatorSettings.
        final Map<String, String> currentSettings = authenticatorSettings;
        final org.codelibs.spnego.SpnegoAuthenticator current = authenticator;
        if (current != null && settings.equals(currentSettings)) {
            return current;
        }
        synchronized (this) {
            if (authenticator != null) {
                if (settings.equals(authenticatorSettings)) {
                    return authenticator;
                }
                logger.info("SPNEGO settings have changed. Reinitializing SPNEGO.");
                destroy();
            }
            try {
                final SpnegoConfig spnegoConfig = new SpnegoConfig();
                final org.codelibs.spnego.SpnegoAuthenticator created = createAuthenticator(spnegoConfig);
                authenticatorSettings = settings;
                authenticator = created;
                // Warn only once initialization has succeeded. A failed attempt leaves authenticator
                // null and is retried on the next login, so warning before this point repeats the
                // same message for every attempt, and the settings cannot matter until SPNEGO runs.
                warnInsecureSettings(spnegoConfig);
                return created;
            } catch (final Exception e) {
                if (logger.isDebugEnabled()) {
                    logger.debug("Failed to initialize SPNEGO.", e);
                }
                throw new SsoStateException("Failed to initialize SPNEGO: " + e.getClass().getName() + ": "
                        + (e.getMessage() == null ? "" : sanitizeForLog(e.getMessage(), MAX_LOGGED_FAILURE_LENGTH)), e);
            }
        }
    }

    /**
     * Reads the current values of the {@link #AUTHENTICATOR_SETTING_KEYS}.
     *
     * A blank value is recorded as empty, as {@link SpnegoConfig#getProperty(String, String)}
     * treats it as unset either way.
     *
     * @return the values by key
     */
    protected Map<String, String> getAuthenticatorSettings() {
        final DynamicProperties systemProperties = ComponentUtil.getSystemProperties();
        final Map<String, String> settings = new LinkedHashMap<>();
        for (final String key : AUTHENTICATOR_SETTING_KEYS) {
            final String value = systemProperties.getProperty(key);
            settings.put(key, StringUtil.isBlank(value) ? StringUtil.EMPTY : value);
        }
        return settings;
    }

    /**
     * Builds a library authenticator from the given configuration.
     *
     * {@link SpnegoFilterConfig#newInstance(FilterConfig)} parses the configuration on every call,
     * unlike the JVM-wide singleton behind {@code getInstance}, and reloads the JAAS login
     * configuration and the Kerberos configuration the files name.
     *
     * @param config the SPNEGO configuration built from the current settings
     * @return a new library authenticator, logged in to the KDC
     * @throws Exception if the configuration is invalid or the server login fails
     */
    protected org.codelibs.spnego.SpnegoAuthenticator createAuthenticator(final SpnegoConfig config) throws Exception {
        return new org.codelibs.spnego.SpnegoAuthenticator(SpnegoFilterConfig.newInstance(config));
    }

    /**
     * Releases the server credential and the login context of a library authenticator.
     *
     * @param target the authenticator to dispose of
     */
    protected void disposeAuthenticator(final org.codelibs.spnego.SpnegoAuthenticator target) {
        try {
            target.dispose();
        } catch (final Exception e) {
            logger.warn("Failed to dispose SPNEGO authenticator.", e);
        }
    }

    /**
     * Logs a warning for security-sensitive settings that are effectively enabled.
     *
     * The coded defaults for these settings are secure, but they only apply when the key is absent
     * from the system properties. An instance that stored the old, permissive values before the
     * defaults were hardened keeps using them silently, so surface them at initialization time.
     *
     * @param config the resolved SPNEGO configuration
     */
    protected void warnInsecureSettings(final SpnegoConfig config) {
        if (Boolean.parseBoolean(config.getInitParameter(Constants.ALLOW_LOCALHOST))) {
            logger.warn("spnego.allow.localhost=true: same-host requests are authenticated as the server OS user "
                    + "without any Kerberos verification. Set it to false unless you fully understand the risk.");
        }
        if (Boolean.parseBoolean(config.getInitParameter(Constants.ALLOW_BASIC))
                && Boolean.parseBoolean(config.getInitParameter(Constants.ALLOW_UNSEC_BASIC))) {
            logger.warn(
                    "spnego.allow.unsecure.basic=true: basic credentials may be sent over plain HTTP. " + "Set it to false and use HTTPS.");
        }
    }

    /**
     * Attempts to obtain login credentials using SPNEGO authentication.
     *
     * This method processes the HTTP request to extract and validate SPNEGO
     * authentication tokens. It handles the SPNEGO handshake process and
     * extracts the user principal from successful authentication.
     *
     * @return The login credential containing the authenticated username,
     *         an ActionResponseCredential for authentication challenges,
     *         or null if no authentication information is available
     * @throws SsoLoginException if SPNEGO authentication fails
     */
    @Override
    public LoginCredential getLoginCredential() {
        return LaRequestUtil.getOptionalRequest().map(request -> {
            if (logger.isDebugEnabled()) {
                logger.debug("Logging in with SPNEGO Authenticator");
            }
            final HttpServletResponse response = LaResponseUtil.getResponse();
            final SpnegoHttpServletResponse spnegoResponse = new SpnegoHttpServletResponse(response);

            // The Basic path destroys the realm before a principal exists, so it has to be checked
            // here, against the request. Doing it before authenticating also keeps a rejected realm
            // from causing an AS-REQ to a foreign KDC.
            rejectDisallowedBasicRealm(request);
            // A Basic header is a password guess against the directory, made from an anonymous
            // endpoint: throttle it the way POST /api/v2/auth/login is throttled, before the
            // library turns it into a Kerberos AS-REQ.
            final String basicUser = getBasicUserName(request.getHeader(Constants.AUTHZ_HEADER));
            if (StringUtil.isNotEmpty(basicUser)) {
                if (isPaddedBasicUserName(basicUser)) {
                    // The KDC and the directory take such a name for the account without the blanks, while Fess
                    // would use it as typed: a second user with the groups of the account but a permission of its
                    // own, which no entry naming the account matches.
                    throw new SsoStateException("Basic user name starts or ends with a blank: username=" + sanitizeForLog(basicUser));
                }
                throttleBasicAttempt(request, basicUser);
            }

            // client/caller principal
            final SpnegoPrincipal principal;
            try {
                principal = getAuthenticator().authenticate(request, spnegoResponse);
                if (logger.isDebugEnabled()) {
                    logger.debug("principal={}", principal);
                }
            } catch (final Exception e) {
                if (e instanceof SsoStateException) {
                    // getAuthenticator() failed: already a one-line refusal, not to be wrapped again.
                    throw (SsoStateException) e;
                }
                final String msg = "Failed to process Authorization Header: " + maskAuthzHeader(request.getHeader(Constants.AUTHZ_HEADER));
                if (logger.isDebugEnabled()) {
                    // Carries the exception, so the stack trace a refusal no longer writes at warn
                    // level is still one log level away when an SSO failure has to be diagnosed.
                    logger.debug(msg, e);
                }
                // The library reports why the handshake failed; keep it, but not every exception
                // carries a message and "null <msg>" helps nobody diagnose an SSO failure. The text
                // is not trusted: the JDK copies the e-text of a KRB-ERROR sent as the token into it.
                final String detail = e.getMessage();
                final String reason = detail == null ? msg : sanitizeForLog(detail, MAX_LOGGED_FAILURE_LENGTH) + " " + msg;
                if (isHandshakeRefusal(e) || isTokenDecodingFailure(e)) {
                    throw new SsoStateException(reason, e);
                }
                throw new SsoLoginException(reason, e);
            }

            // context/auth loop not yet complete
            final boolean status = spnegoResponse.isStatusSet();
            if (logger.isDebugEnabled()) {
                logger.debug("isStatusSet={}", status);
            }
            if (status) {
                if (StringUtil.isNotEmpty(basicUser)) {
                    // With a Basic header the library answers 401 again when the Kerberos login
                    // for that name failed. It does not say why, so a KDC that cannot be reached
                    // counts as a refused password too, as it does for the LDAP form login.
                    recordBasicFailure(request, basicUser);
                }
                // The library has already written and flushed the 401 with its WWW-Authenticate header,
                // so this exception only unwinds the action. Log it at debug level to keep the normal
                // SPNEGO handshake out of the application log.
                return new ActionResponseCredential(() -> {
                    throw new RequestLoggingFilter.RequestClientErrorException("Your request is not authorized.", "401 Unauthorized",
                            HttpServletResponse.SC_UNAUTHORIZED).asLogging(RequestLoggingFilter.DelicateErrorLoggingLevel.DEBUG);
                });
            }

            // assert
            if (null == principal) {
                final String msg = "Principal was null.";
                if (logger.isDebugEnabled()) {
                    logger.debug(msg);
                }
                throw new SsoLoginException(msg);
            }

            return createCredential(request, principal, basicUser);
        }).orElse(null);

    }

    /**
     * Turns the principal of a completed SPNEGO or Basic authentication into the credential of the user.
     *
     * The realm has to be allowed, see {@link #isAllowedRealm(String)}, and the user name, the part of the
     * principal before {@code @}, must not contain a character that a name cannot contain, see
     * {@link #describeControlCharacter(String)}. The user name is the Fess user name and the name looked up in
     * LDAP, so it is kept as the KDC issued it or not used at all: a refused name is logged in one warning that
     * names the character and its position, never the name, and the login is refused.
     *
     * @param request the current request
     * @param principal the authenticated principal
     * @param basicUser the user name of the Basic header, or null or empty for a SPNEGO handshake
     * @return the credential, or null if the user name is refused
     * @throws SsoStateException if the realm is not allowed
     */
    protected LoginCredential createCredential(final HttpServletRequest request, final SpnegoPrincipal principal, final String basicUser) {
        final String[] username = principal.getName().split("@", 2);
        if (logger.isDebugEnabled()) {
            logger.debug("username={}", Arrays.toString(username));
        }
        if (username.length == 2 && StringUtil.isNotBlank(username[1]) && !isAllowedRealm(username[1])) {
            // A refused realm is a rejected request, not a fault: /sso is anonymous, so a stack
            // trace per attempt would let an unauthenticated client fill the log.
            throw new SsoStateException(realmRejectedMessage(username[1]));
        }
        final String unusable = describeControlCharacter(username[0]);
        if (unusable != null) {
            // Before the Basic allowance is given back: the login is refused.
            logger.warn("The user name of the Kerberos principal contains {}. It is used as the user name exactly as the KDC"
                    + " issued it, so it is not rewritten and the login is refused.", unusable);
            return null;
        }
        if (StringUtil.isNotEmpty(basicUser)) {
            clearBasicThrottle(request, basicUser);
        }
        return new SpnegoCredential(username[0]);
    }

    /**
     * Finds the first character of a user name that a name must not contain.
     *
     * <p>The user name of the principal is the Fess user name and the name looked up in LDAP, so it is kept as the KDC
     * issued it or not used at all. A line break, a TAB or another control character in it would be copied into every
     * log line and screen that shows the name, and a format character, which is invisible or reorders the text around
     * it, would make the name read there as something other than what it is. The characters refused are those of
     * {@link Character#isISOControl(int)} (Unicode {@code Cc}), the line and paragraph separators {@code U+2028} and
     * {@code U+2029} ({@code Zl}, {@code Zp}) and the format characters ({@code Cf}) such as the bidirectional
     * overrides and isolates, the zero-width space, {@code U+FEFF}, the soft hyphen and the tag characters. The
     * zero-width non-joiner and joiner {@code U+200C} and {@code U+200D} are accepted: they are part of the spelling of
     * words in scripts such as Persian and the Indic ones, and IDNA allows them in a name (RFC 5892, {@code CONTEXTJ}).
     * The name is read by code point, so a supplementary character is judged whole. Spaces inside the name, letters of
     * any script, combining marks and punctuation such as {@code +} and {@code '} are not touched.</p>
     *
     * @param name The user name.
     * @return A description of the first refused character that does not repeat the name, or null if there is none.
     */
    protected static String describeControlCharacter(final String name) {
        if (name == null) {
            return null;
        }
        for (int i = 0; i < name.length();) {
            final int codePoint = name.codePointAt(i);
            final int type = Character.getType(codePoint);
            if (Character.isISOControl(codePoint) || type == Character.LINE_SEPARATOR || type == Character.PARAGRAPH_SEPARATOR) {
                return String.format("the control character U+%04X at position %d of %d", codePoint, i, name.length());
            }
            // U+200C ZERO WIDTH NON-JOINER and U+200D ZERO WIDTH JOINER are part of the spelling of words in scripts
            // such as Persian and the Indic ones, and IDNA allows them in a name (RFC 5892, CONTEXTJ).
            if (type == Character.FORMAT && codePoint != 0x200C && codePoint != 0x200D) {
                return String.format("the format character U+%04X at position %d of %d", codePoint, i, name.length());
            }
            i += Character.charCount(codePoint);
        }
        return null;
    }

    /**
     * Tells whether the account part of a Basic user name, the part before {@code @}, starts or ends with a blank
     * (a white space or a space character such as {@code U+00A0}). Blanks inside the name are part of it.
     *
     * @param user the user name the Basic header carries, without a domain prefix
     * @return true if the account part is padded
     */
    protected static boolean isPaddedBasicUserName(final String user) {
        final int realmStart = user.indexOf('@');
        final String account = realmStart >= 0 ? user.substring(0, realmStart) : user;
        return !account.isEmpty() && (isBlankCharacter(account.charAt(0)) || isBlankCharacter(account.charAt(account.length() - 1)));
    }

    private static boolean isBlankCharacter(final char c) {
        return Character.isWhitespace(c) || Character.isSpaceChar(c);
    }

    /**
     * Refuses a Basic attempt once its client address or its (address, user name) pair has used up
     * the login allowance, before any password reaches the KDC.
     *
     * The allowance and the lockout are those of {@code POST /api/v2/auth/login}
     * ({@code theme.api.login.*}) and share its {@link LoginRateLimiter}, so a client cannot double
     * its guesses by alternating the two endpoints. As there, the user bucket is keyed by address
     * and name together, so nobody can lock a user out from another address, and only the request
     * that arms a lockout is logged at warn level.
     *
     * @param request the current request
     * @param user the user name the Basic header carries
     * @throws SsoStateException if the attempt is refused
     */
    protected void throttleBasicAttempt(final HttpServletRequest request, final String user) {
        if (user.length() > MAX_BASIC_USER_LENGTH) {
            // The name keys the limiter, so it is bounded as POST /api/v2/auth/login bounds it.
            throw new SsoStateException("Basic user name exceeds " + MAX_BASIC_USER_LENGTH + " characters.");
        }
        final LoginRateLimiter limiter = ComponentUtil.getLoginRateLimiter();
        final FessConfig fessConfig = ComponentUtil.getFessConfig();
        final int lockoutSec = fessConfig.getThemeApiLoginLockoutSecondsAsInteger();
        final String clientIp = getClientIp(request);
        // The raw address keys the limiter; only the text shown in a message or a log is sanitized,
        // as a trusted proxy's X-Real-IP header is passed on as the client sent it.
        final String shownIp = sanitizeForLog(clientIp);
        if (!limiter.allow(LoginRateLimiter.Scope.IP, clientIp, fessConfig.getThemeApiLoginRateLimitPerIpPerMinuteAsInteger(), 60)) {
            if (limiter.lockOut(LoginRateLimiter.Scope.IP, clientIp, lockoutSec)) {
                logger.warn("Basic login rate limit exceeded; locking out for {}s: clientIp={}", lockoutSec, shownIp);
            }
            throw new SsoStateException("Too many Basic login attempts: clientIp=" + shownIp);
        }
        final String userKey = basicUserKey(clientIp, user);
        if (!limiter.peek(LoginRateLimiter.Scope.USER, userKey, fessConfig.getThemeApiLoginRateLimitPerUserPerMinuteAsInteger(), 60)) {
            if (limiter.lockOut(LoginRateLimiter.Scope.USER, userKey, lockoutSec)) {
                logger.warn("Basic login rate limit exceeded; locking out for {}s: username={}, clientIp={}", lockoutSec,
                        sanitizeForLog(user), shownIp);
            }
            throw new SsoStateException("Too many Basic login attempts: username=" + sanitizeForLog(user) + ", clientIp=" + shownIp);
        }
    }

    /**
     * Records a Basic password the directory refused: a {@code LOGIN_FAILURE} line in the audit log,
     * as the login form writes, and one attempt against the (address, user name) allowance.
     *
     * @param request the current request
     * @param user the user name the Basic header carries
     */
    protected void recordBasicFailure(final HttpServletRequest request, final String user) {
        ComponentUtil.getActivityHelper().loginFailure(OptionalThing.of(new SpnegoCredential(sanitizeForLog(user))));
        final LoginRateLimiter limiter = ComponentUtil.getLoginRateLimiter();
        final FessConfig fessConfig = ComponentUtil.getFessConfig();
        final String clientIp = getClientIp(request);
        final String userKey = basicUserKey(clientIp, user);
        if (!limiter.allow(LoginRateLimiter.Scope.USER, userKey, fessConfig.getThemeApiLoginRateLimitPerUserPerMinuteAsInteger(), 60)) {
            final int lockoutSec = fessConfig.getThemeApiLoginLockoutSecondsAsInteger();
            if (limiter.lockOut(LoginRateLimiter.Scope.USER, userKey, lockoutSec)) {
                logger.warn("Basic login rate limit exhausted; locking out for {}s: username={}, clientIp={}", lockoutSec,
                        sanitizeForLog(user), sanitizeForLog(clientIp));
            }
        }
    }

    /**
     * Forgets the attempts of a client whose Basic password was accepted, so a user who mistyped a
     * few times is not held to them after logging in. Only the (address, user) bucket is cleared: the
     * address bucket gives back just the slot this login took, because clearing it would let anyone
     * who holds one valid account reset the allowance for the guesses made at other accounts.
     *
     * @param request the current request
     * @param user the user name the Basic header carries
     */
    protected void clearBasicThrottle(final HttpServletRequest request, final String user) {
        try {
            final LoginRateLimiter limiter = ComponentUtil.getLoginRateLimiter();
            final String clientIp = getClientIp(request);
            limiter.clear(LoginRateLimiter.Scope.USER, basicUserKey(clientIp, user));
            limiter.release(LoginRateLimiter.Scope.IP, clientIp);
        } catch (final RuntimeException e) {
            // The password has already been accepted; forgetting the counters must not fail the login.
            logger.debug("Failed to clear the Basic login counters.", e);
        }
    }

    /**
     * Resolves the client address the allowance is counted against.
     *
     * @param request the current request
     * @return the address {@code RateLimitHelper} resolves, or the remote address when it cannot
     */
    protected String getClientIp(final HttpServletRequest request) {
        try {
            return ComponentUtil.getRateLimitHelper().getClientIp(request);
        } catch (final RuntimeException e) {
            return request.getRemoteAddr();
        }
    }

    /**
     * Builds the user-scope key in the (address, user name) form the v2 login uses.
     *
     * <p>The directory takes {@code alice}, {@code ALICE}, {@code alice@REALM} and {@code DOMAIN\alice} for
     * one account, so the key reduces the name to that account: no domain prefix (up to the first
     * backslash, as the Kerberos login does), no realm suffix, lower case. Otherwise each spelling would
     * get an allowance of its own and the per-account limit would be a limit per spelling.
     *
     * @param clientIp the client address
     * @param user the user name
     * @return the key
     */
    protected static String basicUserKey(final String clientIp, final String user) {
        String account = user;
        final int domainEnd = account.indexOf('\\');
        if (domainEnd >= 0) {
            account = account.substring(domainEnd + 1);
        }
        final int realmStart = account.indexOf('@');
        if (realmStart >= 0) {
            account = account.substring(0, realmStart);
        }
        return clientIp + '\0' + account.toLowerCase(Locale.ROOT);
    }

    /**
     * Tells whether a failed handshake is a request this server refused rather than a fault it
     * suffered, so that it is reported by message instead of by stack trace.
     *
     * <p>{@code /sso} is anonymous, so whatever one rejected request writes to the log is what an
     * unbounded loop of them writes. Three kinds of failure arrive here and all three are decided
     * by what the client sent:
     *
     * <ul>
     * <li>{@link UnsupportedOperationException} -- a header the library refuses to even try: a
     * scheme that is neither Negotiate nor Basic, a Basic header carrying no token, Basic while
     * basic authentication is not supported, or an NTLM token it cannot downgrade.</li>
     * <li>{@link IllegalArgumentException} -- the token itself:
     * {@code SpnegoProvider#parseAuthHeader} does not validate it, so the strict Base64 decoder
     * behind {@code SpnegoAuthScheme#getToken} rejects it, and that decode runs at the top of
     * {@code SpnegoProvider#negotiate} before any scheme dispatch -- so {@code "Negotiate ###"}
     * reaches it whatever the {@code spnego.allow.*} settings say. A decoded Basic token with no
     * {@code ':'} raises it from {@code doBasicAuth} as well.</li>
     * <li>{@link GSSException} -- the token decoded but the acceptor would not take it: not a GSS
     * structure at all, a replayed authenticator, a ticket for another service, clock skew.</li>
     * </ul>
     *
     * <p>The first two already reported by message. The third did not, and it is the cheapest of
     * the three to provoke: a token of three Base64 characters decodes successfully and then fails
     * inside {@code acceptSecContext}, which cost about ninety lines of stack per request -- some
     * two orders of magnitude more than the same request without an {@code Authorization} header.
     *
     * <p>A misconfigured server also surfaces from {@code authenticate()} as {@code GSSException}
     * -- a broken keytab, a wrong SPN -- and those keep being reported, by the message that names
     * them ("Cannot find key of appropriate type to decrypt AP-REQ", "Checksum failed"). What they
     * lose is a stack trace whose frames are the same JDK GSS internals whatever the cause, so it
     * never distinguished a server fault from a client one; the message always did, and it is
     * still logged at warn level for every refusal. The trace itself remains at debug level.
     *
     * <p>A genuine fault of this server cannot arrive as any of the three. Initialization failures
     * are thrown by {@link #getAuthenticator()} as a {@code SsoStateException}, which is none of
     * these types and is passed on as it is; its stack trace is logged at debug level.
     *
     * @param e the exception the handshake failed with
     * @return true when the client determined the failure
     */
    protected boolean isHandshakeRefusal(final Exception e) {
        return e instanceof UnsupportedOperationException || e instanceof IllegalArgumentException || e instanceof GSSException;
    }

    /**
     * Tells whether the JDK failed while it decoded the token of the client. A {@code KRB-ERROR} sent in place of the
     * {@code AP-REQ} without its e-text, or with an empty one, leaves {@code acceptSecContext} as a runtime exception
     * instead of a {@link GSSException}, so it is as much the client's doing as the failures of
     * {@link #isHandshakeRefusal(Exception)}. The same types thrown outside the JDK security classes are faults of
     * this server and keep their stack trace.
     *
     * @param e the exception the handshake failed with
     * @return true when it is a {@link NullPointerException} or an {@link IndexOutOfBoundsException} thrown below a
     *         {@code sun.security} class
     */
    protected boolean isTokenDecodingFailure(final Exception e) {
        return (e instanceof NullPointerException || e instanceof IndexOutOfBoundsException)
                && Arrays.stream(e.getStackTrace()).anyMatch(frame -> frame.getClassName().startsWith("sun.security."));
    }

    /**
     * Rejects a Basic authentication attempt whose user name names a Kerberos realm that is not
     * allowed.
     *
     * The SPNEGO handshake carries the client's real realm in the principal, so it can be validated
     * after the fact. Basic authentication cannot: the library authenticates the name the user
     * typed but then builds the principal from the <em>server</em> realm, and KerberosPrincipal
     * collapses the resulting two-realm name back to that server realm. By the time a principal
     * exists the typed realm is gone, which would leave the allow list unable to govern this path.
     *
     * @param request the current request
     * @throws SsoStateException if the realm named in the header is not allowed
     */
    protected void rejectDisallowedBasicRealm(final HttpServletRequest request) {
        final String realm = getBasicRealm(request.getHeader(Constants.AUTHZ_HEADER));
        if (realm != null && !isAllowedRealm(realm)) {
            // A refused realm is a rejected request, not a fault: /sso is anonymous, so a stack
            // trace per attempt would let an unauthenticated client fill the log.
            throw new SsoStateException(realmRejectedMessage(realm));
        }
    }

    /**
     * Builds the message reported when a Kerberos realm is refused.
     *
     * @param realm the rejected realm
     * @return the message, with the realm sanitized for logging
     */
    protected static String realmRejectedMessage(final String realm) {
        return "Kerberos realm is not allowed: realm=" + sanitizeForLog(realm) + ". Add it to " + SPNEGO_ALLOWED_REALMS
                + " to accept logins from this realm.";
    }

    /**
     * Extracts the user name of a Basic {@code Authorization} header, without a NetBIOS domain
     * prefix, as the library will authenticate it.
     *
     * Only the user name half of the decoded token is read. The password is never returned and
     * never logged.
     *
     * @param authzHeader the raw Authorization header value (may be null)
     * @return the user name, or null when the header is not Basic or cannot be decoded
     */
    protected static String getBasicUserName(final String authzHeader) {
        if (authzHeader == null) {
            return null;
        }
        // The scheme is separated from the token exactly the way SpnegoProvider#parseAuthHeader
        // separates it: the scheme is matched case-insensitively at offset 0, any run of whitespace
        // after it is skipped, and the trimmed remainder is the token. Diverging from that -- by
        // splitting on a literal space, for instance -- leaves headers the library still
        // authenticates (a tab as the separator, or no separator at all) resolving to no realm
        // here, which silently reopens the spnego.allowed.realms bypass this check exists to close.
        final int schemeLength = Constants.BASIC_HEADER.length();
        if (authzHeader.length() < schemeLength || !authzHeader.regionMatches(true, 0, Constants.BASIC_HEADER, 0, schemeLength)) {
            return null;
        }
        int index = schemeLength;
        while (index < authzHeader.length() && Character.isWhitespace(authzHeader.charAt(index))) {
            index++;
        }
        if (index >= authzHeader.length()) {
            return null;
        }
        final String token = authzHeader.substring(index).trim();
        if (token.isEmpty()) {
            return null;
        }
        final byte[] decoded;
        try {
            decoded = Base64.getDecoder().decode(token);
        } catch (final IllegalArgumentException e) {
            // A malformed token is the library's to reject; do not turn it into a realm failure.
            return null;
        }
        final String credentials = new String(decoded, StandardCharsets.UTF_8);
        final int colon = credentials.indexOf(':');
        final String user = colon < 0 ? credentials : credentials.substring(0, colon);
        // The library drops a NetBIOS "DOMAIN\" prefix before authenticating, so mirror it here.
        return user.substring(user.indexOf('\\') + 1);
    }

    /**
     * Extracts the Kerberos realm from the user name of a Basic {@code Authorization} header.
     *
     * Only the user name half of the decoded token is inspected. The password is never returned and
     * never logged.
     *
     * @param authzHeader the raw Authorization header value (may be null)
     * @return the realm the client typed, or null when the header is not Basic, cannot be decoded,
     *         or names no realm
     */
    protected static String getBasicRealm(final String authzHeader) {
        final String name = getBasicUserName(authzHeader);
        if (name == null) {
            return null;
        }
        // Kerberos reads the realm after the last '@', not the first: KerberosPrincipal collapses
        // "alice@a@PARTNER.EXAMPLE" to name "alice@PARTNER.EXAMPLE" in realm "PARTNER.EXAMPLE", and
        // the library hands the typed name straight to the login module, so PARTNER.EXAMPLE is the
        // realm an AS-REQ would actually reach. Splitting on the first '@' names a realm that
        // exists nowhere and that the allow list can therefore only refuse.
        final int at = name.lastIndexOf('@');
        // A name ending in '@' names an empty realm, which KerberosPrincipal rejects outright, so
        // there is nothing here for the allow list to decide.
        if (at < 0 || at == name.length() - 1) {
            return null;
        }
        return name.substring(at + 1);
    }

    /**
     * Bounds a client-supplied value and strips its control characters.
     *
     * A realm refused on the Basic path comes straight from an unauthenticated request and is
     * written to the application log, so a raw newline would let a client forge log lines.
     *
     * @param value the client-supplied value
     * @return a value safe to embed in a log message
     */
    protected static String sanitizeForLog(final String value) {
        return sanitizeForLog(value, MAX_LOGGED_REALM_LENGTH);
    }

    /**
     * Bounds a value to the given length and strips its control characters.
     *
     * @param value the value
     * @param maxLength the length above which the value is cut
     * @return a value safe to embed in a log message
     */
    protected static String sanitizeForLog(final String value, final int maxLength) {
        final String bounded = value.length() > maxLength ? value.substring(0, maxLength) + "..." : value;
        return LOG_UNSAFE_PATTERN.matcher(bounded).replaceAll("?");
    }

    /**
     * Masks an Authorization header so that only its authentication scheme remains.
     *
     * The credential part must never reach the log: a Basic token carries the user name and the
     * password, and even a short prefix of it decodes back to readable characters. The scheme that
     * survives is still client-controlled, so it is bounded and sanitized like any other value
     * taken from the request. The scheme ends at the first whitespace, matching how the library and
     * {@link #getBasicRealm(String)} split the header.
     *
     * @param authzHeader the raw Authorization header value (may be null)
     * @return the scheme followed by a mask, or "null" when the header is absent
     */
    protected static String maskAuthzHeader(final String authzHeader) {
        if (authzHeader == null) {
            return "null";
        }
        int index = 0;
        while (index < authzHeader.length() && !Character.isWhitespace(authzHeader.charAt(index))) {
            index++;
        }
        // Nothing before the first whitespace, or no whitespace at all, means no scheme can be
        // named without echoing part of the credential.
        if (index == 0 || index == authzHeader.length()) {
            return "***";
        }
        return sanitizeForLog(authzHeader.substring(0, index)) + " ***";
    }

    /**
     * SPNEGO filter configuration implementation.
     *
     * This inner class provides configuration parameters for the SPNEGO filter,
     * mapping system properties to SPNEGO configuration values. It handles
     * various authentication settings including Kerberos configuration,
     * authentication modules, and security options.
     */
    protected static class SpnegoConfig implements FilterConfig {

        /**
         * Constructs a new SPNEGO filter configuration.
         */
        public SpnegoConfig() {
            // do nothing
        }

        /**
         * Gets the filter name for this SPNEGO configuration.
         *
         * @return The fully qualified class name of SpnegoAuthenticator
         */
        @Override
        public String getFilterName() {
            return SpnegoAuthenticator.class.getName();
        }

        /**
         * Gets the servlet context. This operation is not supported.
         *
         * @return Never returns, always throws UnsupportedOperationException
         * @throws UnsupportedOperationException Always thrown as this operation is not supported
         */
        @Override
        public ServletContext getServletContext() {
            throw new UnsupportedOperationException("getServletContext() is not supported in SpnegoConfig");
        }

        /**
         * Gets the initialization parameter value for the given parameter name.
         *
         * This method maps SPNEGO configuration parameter names to their corresponding
         * values from system properties or default values. It handles various
         * authentication and security settings for SPNEGO.
         *
         * @param name The name of the initialization parameter
         * @return The parameter value, or null if not found
         */
        @Override
        public String getInitParameter(final String name) {
            switch (name) {
            case Constants.LOGGER_LEVEL: {
                final String logLevel = getProperty(SPNEGO_LOGGER_LEVEL, StringUtil.EMPTY);
                if (StringUtil.isNotBlank(logLevel)) {
                    if (isSupportedLoggerLevel(logLevel)) {
                        return logLevel;
                    }
                    logger.warn("Invalid spnego.logger.level (must be 0-7): {}. Falling back to auto-detection.", logLevel);
                }
                if (logger.isDebugEnabled()) {
                    return "3";
                }
                if (logger.isInfoEnabled()) {
                    return "5";
                }
                if (logger.isWarnEnabled()) {
                    return "6";
                }
                // The library maps every unknown level (including "0") to INFO, so "7" (SEVERE) is
                // the quietest setting it actually understands.
                return "7";
            }
            case Constants.LOGIN_CONF:
                return getResourcePath(getProperty(SPNEGO_LOGIN_CONF, "auth_login.conf"));
            case Constants.KRB5_CONF:
                return getResourcePath(getProperty(SPNEGO_KRB5_CONF, "krb5.conf"));
            case Constants.CLIENT_MODULE:
                return getProperty(SPNEGO_LOGIN_CLIENT_MODULE, "spnego-client");
            case Constants.SERVER_MODULE:
                return getProperty(SPNEGO_LOGIN_SERVER_MODULE, "spnego-server");
            case Constants.PREAUTH_USERNAME:
                // Empty by default so that keytab-based server login is used when the server login
                // module is configured for it (the library only uses a keytab when both preauth
                // username and password are empty).
                return getProperty(SPNEGO_PREAUTH_USERNAME, StringUtil.EMPTY);
            case Constants.PREAUTH_PASSWORD:
                return getProperty(SPNEGO_PREAUTH_PASSWORD, StringUtil.EMPTY);
            case Constants.ALLOW_BASIC:
                // SECURITY NOTE: Basic authentication is enabled by default for compatibility.
                // For production, consider setting spnego.allow.basic to false.
                return getProperty(SPNEGO_ALLOW_BASIC, "true");
            case Constants.ALLOW_UNSEC_BASIC:
                // SECURITY: unsecure basic authentication is disabled by default so that basic
                // credentials are never offered over plain HTTP. When false, basic auth is only
                // offered over HTTPS. Enable only if you fully understand the risk.
                return getProperty(SPNEGO_ALLOW_UNSECURE_BASIC, "false");
            case Constants.PROMPT_NTLM:
                return getProperty(SPNEGO_PROMPT_NTLM, "true");
            case Constants.ALLOW_LOCALHOST:
                // SECURITY: localhost bypass is disabled by default. When enabled, the spnego library
                // authenticates same-host requests as the server OS user without Kerberos verification,
                // which is unsafe behind a same-host reverse proxy. Opt in explicitly if required.
                return getProperty(SPNEGO_ALLOW_LOCALHOST, "false");
            case Constants.ALLOW_DELEGATION:
                return getProperty(SPNEGO_ALLOW_DELEGATION, "false");
            case null:
            default:
                break;
            }
            // NOTE: spnego.exclude.dirs is deliberately not mapped. Only SpnegoHttpFilter consumes it,
            // and Fess calls SpnegoAuthenticator#authenticate directly instead of installing that
            // filter, so honoring the key here would advertise an exclusion that never happens.
            return null;
        }

        /**
         * Determines whether a configured logger level is one the SPNEGO library can consume.
         *
         * The library parses the value with {@link Integer#parseInt(String)}, so a value that only
         * looks numeric still fails initialization once it overflows an int. Anything it does not
         * recognize is mapped to INFO, which makes the documented 0-7 range the useful bound.
         *
         * @param value The configured logger level (not blank)
         * @return true if the value can be handed to the library
         */
        protected static boolean isSupportedLoggerLevel(final String value) {
            try {
                final int level = Integer.parseInt(value);
                return level >= 0 && level <= 7;
            } catch (final NumberFormatException e) {
                return false;
            }
        }

        /**
         * Gets a system property value with a default fallback.
         *
         * A blank value is treated as unset. The admin screen writes every spnego.* key on save, so
         * clearing an input field stores an empty string rather than removing the key, and passing
         * that empty string down to the library turns a simple misconfiguration into an opaque
         * initialization failure.
         *
         * @param key The property key to look up
         * @param defaultValue The default value to return if the property is not set or blank
         * @return The property value or the default value
         */
        protected String getProperty(final String key, final String defaultValue) {
            final String value = ComponentUtil.getSystemProperties().getProperty(key);
            if (StringUtil.isBlank(value)) {
                return defaultValue;
            }
            return value;
        }

        /**
         * Resolves a resource path to an absolute file path.
         *
         * @param path The resource path to resolve
         * @return The resolved absolute file path of the resource
         * @throws SsoLoginException if the file cannot be found
         */
        protected String getResourcePath(final String path) {
            final File file = ResourceUtil.getResourceAsFileNoException(path);
            if (file != null) {
                return file.getAbsolutePath();
            }
            throw new SsoLoginException("SPNEGO configuration file not found: " + path);
        }

        /**
         * Gets the names of all initialization parameters. This operation is not supported.
         *
         * @return Never returns, always throws UnsupportedOperationException
         * @throws UnsupportedOperationException Always thrown as this operation is not supported
         */
        @Override
        public Enumeration<String> getInitParameterNames() {
            throw new UnsupportedOperationException("getInitParameterNames() is not supported in SpnegoConfig");
        }

    }

    /**
     * Determines whether the given Kerberos realm is permitted to log in.
     * The server's own realm is always allowed.
     *
     * @param realm the Kerberos realm extracted from the client principal
     * @return true if the realm is allowed
     */
    protected boolean isAllowedRealm(final String realm) {
        return isAllowedRealm(realm, getAuthenticator().getServerRealm());
    }

    /**
     * Determines whether the given Kerberos realm is permitted, considering the server realm and
     * the comma-separated {@code spnego.allowed.realms} system property (for intentional cross-realm
     * trust setups). When neither the server realm nor an allow list can be determined, the realm is
     * accepted to preserve backward compatibility (a warning is logged).
     *
     * @param realm the Kerberos realm extracted from the client principal
     * @param serverRealm the Kerberos realm of the SPNEGO server principal (may be blank)
     * @return true if the realm is allowed
     */
    protected boolean isAllowedRealm(final String realm, final String serverRealm) {
        final Set<String> allowedRealms = new HashSet<>();
        if (StringUtil.isNotBlank(serverRealm)) {
            allowedRealms.add(serverRealm);
        }
        final String configured = ComponentUtil.getSystemProperties().getProperty(SPNEGO_ALLOWED_REALMS, StringUtil.EMPTY);
        if (StringUtil.isNotBlank(configured)) {
            for (final String r : configured.split(",")) {
                if (StringUtil.isNotBlank(r)) {
                    allowedRealms.add(r.trim());
                }
            }
        }
        if (allowedRealms.isEmpty()) {
            logger.warn("No allowed Kerberos realm could be determined; accepting realm={} without validation.", sanitizeForLog(realm));
            return true;
        }
        return allowedRealms.stream().anyMatch(r -> r.equalsIgnoreCase(realm));
    }

    /**
     * Resolves the SPNEGO credential to a user entity.
     *
     * This method handles the resolution of SPNEGO credentials by checking
     * if the user is an admin user or needs to be authenticated through LDAP.
     *
     * @param resolver The credential resolver to use for user lookup
     */
    @Override
    public void resolveCredential(final LoginCredentialResolver resolver) {
        resolver.resolve(SpnegoCredential.class, credential -> {
            final String username = credential.getUserId();
            if (!ComponentUtil.getFessConfig().isAdminUser(username)) {
                return ComponentUtil.getLdapManager().login(username);
            }
            return OptionalEntity.empty();
        });
    }

}
