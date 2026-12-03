# Upgrading

Notes for moving an existing installation of this plugin to a newer release.

## Upgrading to 15.10

**`spnego.*` settings given by a JVM option or an environment variable now take effect.** A `spnego.*` key that
`system.properties` does not hold used to be ignored by the authenticator when it was given as
`-Dfess.system.<key>` or `FESS_SYSTEM_<KEY>`, although the General screen showed such a value as in effect. It is
now applied. Before upgrading, check the JVM options and the environment of the server for `spnego.*` values you do
not intend to use, in particular `spnego.allow.localhost` and `spnego.allow.unsecure.basic`. A value stored in
`system.properties` still wins.
