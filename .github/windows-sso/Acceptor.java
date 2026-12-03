import java.net.InetSocketAddress;
import java.security.PrivilegedExceptionAction;
import java.util.Base64;
import java.util.Map;

import javax.security.auth.Subject;
import javax.security.auth.login.AppConfigurationEntry;
import javax.security.auth.login.Configuration;
import javax.security.auth.login.LoginContext;

import org.ietf.jgss.GSSContext;
import org.ietf.jgss.GSSCredential;
import org.ietf.jgss.GSSManager;
import org.ietf.jgss.Oid;

import com.sun.net.httpserver.HttpServer;

/** Spike: a minimal Negotiate acceptor. Arguments: keytab URI, service principal. */
public class Acceptor {
    public static void main(final String[] args) throws Exception {
        final Configuration conf = new Configuration() {
            @Override
            public AppConfigurationEntry[] getAppConfigurationEntry(final String name) {
                return new AppConfigurationEntry[] { new AppConfigurationEntry("com.sun.security.auth.module.Krb5LoginModule",
                        AppConfigurationEntry.LoginModuleControlFlag.REQUIRED, Map.of("storeKey", "true", "useKeyTab", "true",
                                "isInitiator", "false", "keyTab", args[0], "principal", args[1])) };
            }
        };
        final LoginContext login = new LoginContext("server", null, null, conf);
        login.login();
        final GSSManager manager = GSSManager.getInstance();
        final HttpServer server = HttpServer.create(new InetSocketAddress("0.0.0.0", 8099), 0);
        server.createContext("/", exchange -> {
            final String header = exchange.getRequestHeaders().getFirst("Authorization");
            int status = 401;
            String body = "no authorization";
            try {
                if (header != null && header.startsWith("Negotiate ")) {
                    final byte[] token = Base64.getDecoder().decode(header.substring(10).trim());
                    System.out.println("token: " + token.length + " bytes, starts " + (token[0] & 0xff));
                    final String name = Subject.doAs(login.getSubject(), (PrivilegedExceptionAction<String>) () -> {
                        final GSSCredential cred = manager.createCredential(null, GSSCredential.INDEFINITE_LIFETIME,
                                new Oid("1.3.6.1.5.5.2"), GSSCredential.ACCEPT_ONLY);
                        final GSSContext context = manager.createContext(cred);
                        final byte[] out = context.acceptSecContext(token, 0, token.length);
                        if (out != null) {
                            exchange.getResponseHeaders().add("WWW-Authenticate", "Negotiate " + Base64.getEncoder().encodeToString(out));
                        }
                        return context.isEstablished() ? context.getSrcName().toString() : null;
                    });
                    if (name != null) {
                        status = 200;
                        body = "authenticated " + name;
                    }
                    System.out.println(body);
                }
            } catch (final Exception e) {
                body = String.valueOf(e.getCause() == null ? e : e.getCause());
                System.out.println(body);
            }
            if (status == 401 && !exchange.getResponseHeaders().containsKey("WWW-Authenticate")) {
                exchange.getResponseHeaders().add("WWW-Authenticate", "Negotiate");
            }
            final byte[] bytes = body.getBytes();
            exchange.sendResponseHeaders(status, bytes.length);
            exchange.getResponseBody().write(bytes);
            exchange.close();
        });
        server.start();
    }
}
