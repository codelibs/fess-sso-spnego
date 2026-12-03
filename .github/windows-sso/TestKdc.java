import java.io.File;
import java.nio.file.Files;

import org.apache.kerby.kerberos.kerb.server.KdcConfigKey;
import org.apache.kerby.kerberos.kerb.server.SimpleKdcServer;

/**
 * A throwaway KDC for the Windows SSO test. Arguments: work directory, port, realm, service principal without
 * the realm, then user names. Every user gets the password in the environment variable TEST_PASSWORD. The
 * service key is written to service.keytab and the file "ready" appears once the KDC answers.
 */
public class TestKdc {
    public static void main(final String[] args) throws Exception {
        final File dir = new File(args[0]);
        dir.mkdirs();
        final int port = Integer.parseInt(args[1]);
        final String realm = args[2];
        final SimpleKdcServer kdc = new SimpleKdcServer();
        kdc.setWorkDir(dir);
        kdc.setKdcRealm(realm);
        kdc.setKdcHost("127.0.0.1");
        kdc.setAllowTcp(true);
        kdc.setAllowUdp(true);
        kdc.setKdcTcpPort(port);
        kdc.setKdcUdpPort(port);
        kdc.init();
        // the Windows client does not continue after the pre-authentication demand of this KDC
        kdc.getKdcConfig().setBoolean(KdcConfigKey.PREAUTH_REQUIRED, false);
        kdc.createPrincipal(args[3] + "@" + realm);
        kdc.exportPrincipal(args[3] + "@" + realm, new File(dir, "service.keytab"));
        for (int i = 4; i < args.length; i++) {
            kdc.createPrincipal(args[i] + "@" + realm, System.getenv("TEST_PASSWORD"));
        }
        kdc.start();
        Files.writeString(new File(dir, "ready").toPath(), "ok");
        Thread.currentThread().join();
    }
}
