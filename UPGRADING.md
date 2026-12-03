# Upgrading

Notes for moving an existing installation of this plugin to a newer release.

## Upgrading to 15.10

**`spnego.*` settings given by a JVM option or an environment variable now take effect.** A `spnego.*` key that
`system.properties` does not hold used to be ignored by the authenticator when it was given as
`-Dfess.system.<key>` or `FESS_SYSTEM_<KEY>`, although the General screen showed such a value as in effect. It is
now applied. Before upgrading, check the JVM options and the environment of the server for `spnego.*` values you do
not intend to use, in particular `spnego.allow.localhost` and `spnego.allow.unsecure.basic`. A value stored in
`system.properties` still wins.

**Basic authentication now needs a service ticket for the server principal.** A password the KDC accepts no longer
signs a user in by itself: the SPNEGO library also requests a service ticket for the principal of the server and
accepts it with the server's key, so that a KDC without that key cannot vouch for a user. In Active Directory the
account of the server principal needs a service principal name, and a user of another realm needs a trust that leads
to the realm of the server. A login refused for this reason answers 401 like a wrong password. The audit log and
`fess.log` show only the failed login; the library logs the reason to the log of the servlet container
(`logs/server_0.log` in the ZIP distribution) as `Basic Auth refused: ...`.
