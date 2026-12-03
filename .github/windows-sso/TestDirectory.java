import com.unboundid.ldap.listener.InMemoryDirectoryServer;
import com.unboundid.ldap.listener.InMemoryDirectoryServerConfig;
import com.unboundid.ldap.listener.InMemoryListenerConfig;

/**
 * A throwaway directory holding the groups of the test users, with the attribute names of Active Directory.
 * Arguments: port. The administrator is "cn=Directory Manager" with the password in TEST_PASSWORD.
 */
public class TestDirectory {
    private static final String BASE = "dc=example,dc=test";

    public static void main(final String[] args) throws Exception {
        final InMemoryDirectoryServerConfig config = new InMemoryDirectoryServerConfig(BASE);
        config.addAdditionalBindCredentials("cn=Directory Manager", System.getenv("TEST_PASSWORD"));
        // no schema: sAMAccountName and memberOf are plain attributes here
        config.setSchema(null);
        config.setListenerConfigs(InMemoryListenerConfig.createLDAPConfig("test", Integer.parseInt(args[0])));
        final InMemoryDirectoryServer server = new InMemoryDirectoryServer(config);
        server.add("dn: " + BASE, "objectClass: domain", "dc: example");
        addUser(server, "alice", "sales");
        addUser(server, "bob", "dev");
        server.startListening();
        System.out.println("directory ready");
        Thread.currentThread().join();
    }

    private static void addUser(final InMemoryDirectoryServer server, final String name, final String group) throws Exception {
        server.add("dn: cn=" + name + "," + BASE, "objectClass: user", "cn: " + name, "sAMAccountName: " + name,
                "memberOf: cn=" + group + "," + BASE);
    }
}
