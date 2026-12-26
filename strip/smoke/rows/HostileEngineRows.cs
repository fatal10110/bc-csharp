using System;
using System.IO;
using System.Text;
using TurboHTTP.SecureProtocol.Org.BouncyCastle.Tls;
using BaseTls = Org.BouncyCastle.Tls;

namespace TurboSmoke
{
    /// <summary>
    /// #86: what the protocol engine does with record sequences only a hostile (or odd) server sends; the servers are
    /// in SmokeHostileEngineServers. E15 cuts:
    /// (1) TLS 1.3 handshake bytes after a message that changes the receiving key (ServerHello, Finished, KeyUpdate)
    /// in the same record fail with unexpected_message (RFC 8446 5.1), whole message or a partial header, while
    /// flights that share one key may still be coalesced or split at any byte;
    /// (2) a TLS 1.3 warning alert other than close_notify and user_canceled is an error alert (RFC 8446 6);
    /// (3) a KeyUsage without any bit octet (03 01 00) is a bad_certificate.
    /// The "tolerated" rows record input that stays ignored without a count bound (the journal entry has the bound
    /// that makes it acceptable). Item 1 rows run on the blocking and the non-blocking API.
    /// </summary>
    public sealed class HostileEngineRows : SmokeRowGroup
    {
        private const int Flood = 4096;
        private const short UnknownAlert = 200;
        private const int WholeMessage = int.MaxValue;
        /// <summary>Less than a handshake header: the engine cannot even see a message type.</summary>
        private const int PartialHeader = 2;

        private static readonly string[] Alpn = { "http/1.1" };
        private static readonly byte[] Ping = Encoding.ASCII.GetBytes("smoke ping");

        private static readonly Lazy<SmokeServerKey> Key =
            new Lazy<SmokeServerKey>(() => SmokeServerKey.CreateEcdsa("secp256r1"));

        public override string Name => "hostile-engine";

        public override void AddRows(SmokeRows rows)
        {
            foreach (bool nonBlocking in new[] { false, true })
            {
                bool mode = nonBlocking;
                string suffix = mode ? "-nonblocking" : "-blocking";
                AddKeyChangeRows(rows, mode, suffix);
                AddCoalescedRows(rows, mode, suffix);
            }

            // Item 2, TLS 1.3 alerts: an error alert is one whatever its level says.
            rows.Add("alert-tls13-warning-unknown-200-fatal", () => AssertAlertFatal(UnknownAlert));
            rows.Add("alert-tls13-warning-bad-certificate-fatal",
                () => AssertAlertFatal(AlertDescription.bad_certificate));
            rows.Add("alert-tls13-warning-user-canceled-tolerated",
                () => AssertTolerated(true, ContentType.alert, WarningAlert(AlertDescription.user_canceled), 1));

            // Item 2, ignored input without a count bound: recorded, not cut.
            rows.Add("flood-tls12-warning-unknown-200-tolerated",
                () => AssertTolerated(false, ContentType.alert, WarningAlert(UnknownAlert), Flood));
            rows.Add("flood-tls13-user-canceled-tolerated",
                () => AssertTolerated(true, ContentType.alert, WarningAlert(AlertDescription.user_canceled), Flood));
            rows.Add("flood-tls13-empty-application-data-tolerated",
                () => AssertTolerated(true, ContentType.application_data, Array.Empty<byte>(), Flood));
            rows.Add("flood-tls12-empty-application-data-tolerated",
                () => AssertTolerated(false, ContentType.application_data, Array.Empty<byte>(), Flood));
            rows.Add("flood-tls13-change-cipher-spec-tolerated",
                () => AssertEcho(new EngineServer(Key.Value, true), new ChangeCipherSpecFlood(Flood), null, true));

            // Item 3: KeyUsage BIT STRING without content octets, and the same certificate with digitalSignature.
            byte[] empty = { 0x03, 0x01, 0x00 };
            byte[] digitalSignature = { 0x03, 0x02, 0x07, 0x80 };
            rows.Add("key-usage-empty-tls13-bad-certificate", () => AssertKeyUsageRejected(empty, true));
            rows.Add("key-usage-empty-tls12-bad-certificate", () => AssertKeyUsageRejected(empty, false));
            rows.Add("key-usage-digital-signature-tls13-control", () => AssertKeyUsageAccepted(digitalSignature, true));
            rows.Add("key-usage-digital-signature-tls12-control", () => AssertKeyUsageAccepted(digitalSignature, false));
        }

        /// <summary>Item 1: each key change, followed by a whole message and by a partial header.</summary>
        private static void AddKeyChangeRows(SmokeRows rows, bool nonBlocking, string suffix)
        {
            foreach (int count in new[] { WholeMessage, PartialHeader })
            {
                int bytes = count;
                string after = bytes == WholeMessage ? "-then-message" : "-then-partial-header";
                rows.Add("key-change-server-hello" + after + suffix, () => AssertHandshakeRejected(
                    new EngineServer(Key.Value, true), new ServerHelloSpansKeyChange(bytes), nonBlocking));
                rows.Add("key-change-server-hello-after-retry" + after + suffix, () =>
                {
                    var server = new EngineServer(Key.Value, true) { OnlyGroup = BaseTls.NamedGroup.secp521r1 };
                    var script = new ServerHelloSpansKeyChange(bytes);
                    AssertHandshakeRejected(server, script, nonBlocking);
                    SmokeAssert.True(script.Retried, "the server sent a HelloRetryRequest");
                });
                rows.Add("key-change-finished" + after + suffix, () => AssertHandshakeRejected(
                    new EngineServer(Key.Value, true),
                    new MessageSpansKeyChange(BaseTls.HandshakeType.finished, bytes), nonBlocking));
                rows.Add("key-change-key-update" + after + suffix, () =>
                {
                    using (SmokeServerHost host = SmokeHostileEngineServers.Start(new EngineServer(Key.Value, true),
                        new MessageSpansKeyChange(BaseTls.HandshakeType.key_update, bytes),
                        protocol => protocol.SendKeyUpdate()))
                    {
                        SmokeTlsClient client = CreateClient();
                        AssertUnexpectedMessage(() => Echo(host, client, nonBlocking), client);
                        SmokeAssert.Equal("1.3", client.NegotiatedVersion, "version (the handshake completes first)");
                        host.Join();
                    }
                });
            }
        }

        /// <summary>Item 1, the other side: messages under one key, in one record or cut across three.</summary>
        private static void AddCoalescedRows(SmokeRows rows, bool nonBlocking, string suffix)
        {
            foreach (int count in new[] { 1, 3 })
            {
                int records = count;
                foreach (bool version in new[] { true, false })
                {
                    bool tls13 = version;
                    rows.Add("coalesced-" + (tls13 ? "tls13" : "tls12") + "-flight-in-" + records + "-accepted" + suffix,
                        () =>
                        {
                            var script = new CoalescedFlights(records) { Tls13 = tls13 };
                            AssertEcho(new EngineServer(Key.Value, tls13), script,
                                tls13 ? (Action<EngineServerProtocol>)(p => p.SendKeyUpdate()) : null, nonBlocking);
                            SmokeAssert.Equal(4, script.Coalesced, "messages in the coalesced flight");
                        });
                }
            }
        }

        private static byte[] WarningAlert(short description) =>
            new[] { (byte)AlertLevel.warning, (byte)description };

        private static SmokeTlsClient CreateClient() => CreateClient(Key.Value.CertificateDer);

        private static SmokeTlsClient CreateClient(byte[] certificateDer) =>
            SmokeClient.CreateClient("localhost", Alpn, SmokeTlsAuthentication.Pinned(certificateDer));

        private static void AssertHandshakeRejected(EngineServer server, EngineScript script, bool nonBlocking)
        {
            using (SmokeServerHost host = SmokeHostileEngineServers.Start(server, script))
            {
                SmokeTlsClient client = CreateClient();
                AssertUnexpectedMessage(() => Echo(host, client, nonBlocking), client);
                // Set by NotifyHandshakeComplete: the client never reported the handshake as complete.
                SmokeAssert.True(client.NegotiatedVersion == null, "the handshake completed before it failed");
                host.Join();
            }
        }

        private static void AssertUnexpectedMessage(Action body, SmokeTlsClient client)
        {
            TlsFatalAlert alert = SmokeAssert.Throws<TlsFatalAlert>(body, "handshake bytes across a key change");
            SmokeAssert.Equal(AlertDescription.GetText(AlertDescription.unexpected_message),
                AlertDescription.GetText(alert.AlertDescription), "alert (" + SmokeRunner.Describe(alert) + ")");
        }

        private static void AssertAlertFatal(short description)
        {
            using (SmokeServerHost host = SmokeHostileEngineServers.Start(new EngineServer(Key.Value, true),
                new EngineScript(),
                protocol => protocol.Wire.Cipher.Emit(ContentType.alert, WarningAlert(description))))
            {
                TlsFatalAlertReceived received = SmokeAssert.Throws<TlsFatalAlertReceived>(
                    () => Echo(host, CreateClient(), true), "TLS 1.3 warning alert " + description);
                SmokeAssert.Equal(description, received.AlertDescription, "alert received");
                host.Join();
            }
        }

        /// <summary><paramref name="count"/> records with this content after the handshake change nothing: the echo
        /// that follows them arrives.</summary>
        private static void AssertTolerated(bool tls13, short contentType, byte[] content, int count) =>
            AssertEcho(new EngineServer(Key.Value, tls13), new EngineScript(), protocol =>
            {
                for (int i = 0; i < count; i++)
                {
                    protocol.Wire.Cipher.Emit(contentType, content);
                }
            }, true);

        private static void AssertEcho(EngineServer server, EngineScript script,
            Action<EngineServerProtocol> afterHandshake, bool nonBlocking)
        {
            using (SmokeServerHost host = SmokeHostileEngineServers.Start(server, script, afterHandshake))
            {
                Echo(host, CreateClient(), nonBlocking);
                AssertServerClean(host);
            }
        }

        private static void AssertKeyUsageRejected(byte[] keyUsageDer, bool tls13)
        {
            byte[] leaf = SmokeHostileEngineServers.CertificateWithKeyUsage(Key.Value, keyUsageDer);
            using (SmokeServerHost host = SmokeServerHost.StartTls(new SmokeHostileTlsServer(Key.Value, leaf, tls13)))
            {
                TlsFatalAlert alert = SmokeAssert.Throws<TlsFatalAlert>(
                    () => Echo(host, CreateClient(leaf), true), "certificate with an empty KeyUsage");
                SmokeAssert.Equal(AlertDescription.GetText(AlertDescription.bad_certificate),
                    AlertDescription.GetText(alert.AlertDescription), "alert (" + SmokeRunner.Describe(alert) + ")");
                host.Join();
            }
        }

        private static void AssertKeyUsageAccepted(byte[] keyUsageDer, bool tls13)
        {
            byte[] leaf = SmokeHostileEngineServers.CertificateWithKeyUsage(Key.Value, keyUsageDer);
            using (SmokeServerHost host = SmokeServerHost.StartTls(new SmokeHostileTlsServer(Key.Value, leaf, tls13)))
            {
                Echo(host, CreateClient(leaf), true);
                AssertServerClean(host);
            }
        }

        private static void AssertServerClean(SmokeServerHost host)
        {
            Exception error = host.Join();
            SmokeAssert.True(error == null, "server failed: " + (error == null ? "" : SmokeRunner.Describe(error)));
        }

        /// <summary>Connects, sends <see cref="Ping"/>, reads it back and closes.</summary>
        private static void Echo(SmokeServerHost host, SmokeTlsClient client, bool nonBlocking)
        {
            var data = new byte[Ping.Length];
            if (nonBlocking)
            {
                using (var connection = SmokeNonBlockingConnection.Connect(SmokeServerHost.Address, host.Port, client))
                {
                    connection.Write(Ping);
                    ReadExactly(connection.Read, data);
                }
            }
            else
            {
                using (SmokeConnection connection = SmokeClient.Connect(SmokeServerHost.Address, host.Port, client))
                {
                    connection.Stream.Write(Ping, 0, Ping.Length);
                    ReadExactly(connection.Stream.Read, data);
                }
            }
            SmokeAssert.Equal(Ping, data, "echoed application data");
        }

        private static void ReadExactly(Func<byte[], int, int, int> read, byte[] data)
        {
            int done = 0;
            while (done < data.Length)
            {
                int n = read(data, done, data.Length - done);
                SmokeAssert.True(n > 0, "connection closed before the echo arrived");
                done += n;
            }
        }
    }
}
