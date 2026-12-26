using System;
using System.Net.Sockets;
using System.Text;
using TurboHTTP.SecureProtocol.Org.BouncyCastle.Security;
using TurboHTTP.SecureProtocol.Org.BouncyCastle.Tls;
using TurboHTTP.SecureProtocol.Org.BouncyCastle.Tls.Crypto.Impl.BC;
using UpstreamAlertDescription = Org.BouncyCastle.Tls.AlertDescription;
using UpstreamTlsFatalAlertReceived = Org.BouncyCastle.Tls.TlsFatalAlertReceived;

namespace TurboSmoke
{
    /// <summary>
    /// #81: what turboHTTP's glue (strip/roots) relies on in the engine and a bump could change without a compile
    /// error.
    /// <list type="bullet">
    /// <item>ALPN: a server selects a protocol the client did not offer. The engine does NOT reject it: with the
    /// client's check off the handshake completes and reports the unoffered name (alpn-unoffered-engine-accepts-*).
    /// Only the client's ProcessServerExtensions check, the consumer's, fails the handshake
    /// (alpn-unoffered-client-rejects-*).</item>
    /// <item>TlsFatalAlert.Message is "name(code); detail", which BouncyCastleTlsProvider.AlertDetail parses.</item>
    /// <item>One shared SecureRandom, reseeded with SetSeed(GenerateSeed(32)) before each handshake
    /// (BouncyCastleTlsProvider.HandshakeRandom).</item>
    /// </list>
    /// </summary>
    public sealed class ConsumerContractRows : SmokeRowGroup
    {
        private const string Unoffered = "smoke/unoffered";

        private const int BufferSize = 16 * 1024 + 2048 + 5;

        private static readonly string[] Alpn = { "h2", "http/1.1" };

        private static readonly Lazy<SmokeServerKey> Key =
            new Lazy<SmokeServerKey>(() => SmokeServerKey.CreateEcdsa("secp256r1"));

        public override string Name => "consumer-contract";
        public override int Order => 56;

        public override void AddRows(SmokeRows rows)
        {
            rows.Add("alpn-unoffered-client-rejects-tls13", () => ClientRejectsUnofferedAlpn(true));
            rows.Add("alpn-unoffered-client-rejects-tls12", () => ClientRejectsUnofferedAlpn(false));
            rows.Add("alpn-unoffered-engine-accepts-tls13", () => EngineAcceptsUnofferedAlpn(true));
            rows.Add("alpn-unoffered-engine-accepts-tls12", () => EngineAcceptsUnofferedAlpn(false));
            rows.Add("fatal-alert-message-format", FatalAlertMessageFormat);
            rows.Add("shared-random-reseeded-per-handshake", SharedRandomReseededPerHandshake);
        }

        /// <summary>The engine is driven by hand (as in NonBlockingRows) so the socket stays open after the failure:
        /// the client sends its alert, half-closes and reads the rest of the server's flight, and the server always
        /// gets to read the alert.</summary>
        private static void ClientRejectsUnofferedAlpn(bool tls13)
        {
            using (SmokeServerHost host = SmokeServerHost.StartTls(CreateServer(tls13)))
            using (var tcp = new TcpClient())
            {
                tcp.ReceiveTimeout = SmokeClient.DefaultReceiveTimeoutMillis;
                tcp.SendTimeout = SmokeClient.DefaultReceiveTimeoutMillis;
                tcp.Connect(SmokeServerHost.Address, host.Port);
                NetworkStream net = tcp.GetStream();
                SmokeTlsClient client = SmokeClient.CreateClient("localhost", Alpn,
                    SmokeTlsAuthentication.Pinned(Key.Value.CertificateDer));
                var protocol = new TlsClientProtocol();
                byte[] buffer = new byte[BufferSize];
                protocol.Connect(client);
                Drain(protocol, net, buffer);
                TlsFatalAlert e = SmokeAssert.Throws<TlsFatalAlert>(() =>
                {
                    while (protocol.IsHandshaking)
                    {
                        int n = net.Read(buffer, 0, buffer.Length);
                        SmokeAssert.True(n > 0, "server closed before its ALPN selection arrived");
                        protocol.OfferInput(buffer, 0, n);
                        Drain(protocol, net, buffer);
                    }
                }, "handshake with an unoffered ALPN selection");

                // The message is the client's, so the rejection is its check and not one in the engine.
                SmokeAssert.Equal("illegal_parameter(47); server selected application protocol '" + Unoffered
                    + "', which the client did not offer (RFC 7301 section 3.2)", e.Message, "alert message");
                SmokeAssert.Equal(AlertDescription.illegal_parameter, e.AlertDescription, "alert code");
                SmokeAssert.True(protocol.IsClosed && protocol.IsFailed, "engine closed and failed");
                SmokeAssert.True(client.NegotiatedAlpn == null && client.NegotiatedVersion == null,
                    "nothing reported as negotiated");

                Drain(protocol, net, buffer);
                tcp.Client.Shutdown(SocketShutdown.Send);
                while (net.Read(buffer, 0, buffer.Length) > 0)
                {
                    // Discard the rest of the server's flight: closing with unread data could reset the connection
                    // before the server has read the alert.
                }
                Exception serverError = host.Join();
                var received = serverError as UpstreamTlsFatalAlertReceived;
                SmokeAssert.True(received != null, "server saw: " + Describe(serverError));
                SmokeAssert.Equal(UpstreamAlertDescription.illegal_parameter, received.AlertDescription,
                    "alert received by the server");
            }
        }

        /// <summary>Records the engine's own behaviour. If a bump makes the engine reject the selection, this row
        /// fails: turn it into a rejection row then (the consumer's check becomes a second line of defence).</summary>
        private static void EngineAcceptsUnofferedAlpn(bool tls13)
        {
            SmokeTlsClient client = SmokeClient.CreateClient("localhost", Alpn,
                SmokeTlsAuthentication.Pinned(Key.Value.CertificateDer));
            client.RejectUnofferedAlpn = false;
            Echo(CreateServer(tls13), client);
            SmokeAssert.Equal(tls13 ? "1.3" : "1.2", client.NegotiatedVersion, "version");
            SmokeAssert.Equal(Unoffered, client.NegotiatedAlpn, "ALPN the engine reports");
        }

        /// <summary>Literals, not GetText: the consumer builds its prefix with GetText, so both are pinned.</summary>
        private static void FatalAlertMessageFormat()
        {
            const short code = AlertDescription.bad_certificate;
            SmokeAssert.Equal("bad_certificate(42)", AlertDescription.GetText(code), "GetText");
            SmokeAssert.Equal("bad_certificate(42); some detail", new TlsFatalAlert(code, "some detail").Message,
                "message with a detail");
            SmokeAssert.Equal("bad_certificate(42); some detail",
                new TlsFatalAlert(code, "some detail", new InvalidOperationException("cause")).Message,
                "message with a detail and a cause");
            SmokeAssert.Equal("bad_certificate(42)", new TlsFatalAlert(code).Message, "message without a detail");
            SmokeAssert.Equal("bad_certificate(42)", new TlsFatalAlertReceived(code).Message,
                "message of a received alert");
        }

        private static void SharedRandomReseededPerHandshake()
        {
            var shared = new SecureRandom();
            byte[] previous = null;
            foreach (bool tls13 in new[] { true, false })
            {
                byte[] seed = shared.GenerateSeed(32);
                SmokeAssert.Equal(32, seed.Length, "seed length");
                SmokeAssert.True(previous == null || !previous.AsSpan().SequenceEqual(seed), "two seeds are equal");
                previous = seed;
                shared.SetSeed(seed);

                var server = new SmokeTlsServer(Key.Value);
                server.Versions = tls13 ? SmokeTlsServer.Tls13Only : SmokeTlsServer.Tls12Only;
                var client = new SmokeTlsClient(new BcTlsCrypto(shared), "localhost", Alpn,
                    SmokeTlsAuthentication.Pinned(Key.Value.CertificateDer));
                Echo(server, client);
                SmokeAssert.Equal(tls13 ? "1.3" : "1.2", client.NegotiatedVersion, "version");
                SmokeAssert.Equal("h2", client.NegotiatedAlpn, "ALPN");
            }
        }

        private static SmokeTlsServer CreateServer(bool tls13)
        {
            var server = new SmokeFixedAlpnServer(Key.Value, Unoffered);
            server.Versions = tls13 ? SmokeTlsServer.Tls13Only : SmokeTlsServer.Tls12Only;
            return server;
        }

        /// <summary>Handshake in the consumer's non-blocking mode, one message echoed, clean close.</summary>
        private static void Echo(SmokeTlsServer server, SmokeTlsClient client)
        {
            using (SmokeServerHost host = SmokeServerHost.StartTls(server))
            {
                using (var connection = SmokeNonBlockingConnection.Connect(SmokeServerHost.Address, host.Port, client))
                {
                    byte[] ping = Encoding.ASCII.GetBytes("smoke ping");
                    connection.Write(ping);
                    byte[] echo = new byte[ping.Length];
                    int read = 0;
                    while (read < echo.Length)
                    {
                        int n = connection.Read(echo, read, echo.Length - read);
                        SmokeAssert.True(n > 0, "connection closed before the echo");
                        read += n;
                    }
                    SmokeAssert.Equal(ping, echo, "echoed application data");
                }
                Exception serverError = host.Join();
                SmokeAssert.True(serverError == null, "server failed: " + Describe(serverError));
            }
        }

        private static void Drain(TlsClientProtocol protocol, NetworkStream net, byte[] buffer)
        {
            int n;
            while ((n = protocol.ReadOutput(buffer, 0, buffer.Length)) > 0)
            {
                net.Write(buffer, 0, n);
            }
        }

        private static string Describe(Exception e) => e == null ? "no error" : SmokeRunner.Describe(e);
    }
}
