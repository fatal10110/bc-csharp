using System;
using System.Text;
using TurboHTTP.SecureProtocol.Org.BouncyCastle.Tls;

namespace TurboSmoke
{
    /// <summary>
    /// #87: TLS 1.2 client behaviour that no plan item asks for but a bump could change unnoticed. A ServerHello
    /// without renegotiation_info is refused (RFC 5746 4.1: a client that refuses sends handshake_failure), and a
    /// HelloRequest after the handshake is answered with a no_renegotiation warning, with no new ClientHello
    /// (RFC 5246 7.2.2, 7.4.1.1). Servers: <see cref="SmokeTls12PolicyServers"/>.
    /// </summary>
    public sealed class Tls12PolicyRows : SmokeRowGroup
    {
        private const string HandshakeFailure = "alert fatal(2) handshake_failure(40)";
        private const string UnexpectedMessage = "alert fatal(2) unexpected_message(10)";

        public override string Name => "tls12-policy";

        public override void AddRows(SmokeRows rows)
        {
            rows.Add("tls12-no-renegotiation-info-rejected", () =>
            {
                // Control first: the same flight with the extension gets past the ServerHello, to the tripwire.
                AssertServerHello(true, AlertDescription.unexpected_message, UnexpectedMessage);
                AssertServerHello(false, AlertDescription.handshake_failure, HandshakeFailure);
            }, 30000);
            rows.Add("tls12-hello-request-post-handshake", HelloRequestIsRefused, 30000);
        }

        private static void AssertServerHello(bool renegotiationInfo, short expected, string expectedOnWire)
        {
            string flight = "ServerHello " + (renegotiationInfo ? "with" : "without") + " renegotiation_info: ";
            var log = new SmokeServerLog();
            using (SmokeServerHost host = SmokeTls12PolicyServers.StartServerHello(renegotiationInfo, log))
            {
                SmokeTlsClient client = CreateClient();
                TlsFatalAlert alert = SmokeAssert.Throws<TlsFatalAlert>(
                    () => SmokeClient.Connect(SmokeServerHost.Address, host.Port, client).Dispose(),
                    flight + "handshake");
                AssertServerFinished(host, flight);
                SmokeAssert.Equal(AlertDescription.GetText(expected), AlertDescription.GetText(alert.AlertDescription),
                    flight + "alert raised");
                SmokeAssert.Equal(expectedOnWire, log.ToString(), flight + "alert the server received");
            }
        }

        /// <summary>The client handles the HelloRequest while it reads the server's first message, so its answer is
        /// on the wire before its own second message: the order of the log is fixed.</summary>
        private static void HelloRequestIsRefused()
        {
            byte[] fromServer = Encoding.ASCII.GetBytes("push");
            byte[] fromClient = Encoding.ASCII.GetBytes("ping");
            SmokeAssert.Equal(SmokeTls12PolicyServers.MessageLength, fromClient.Length, "message length");
            var log = new SmokeServerLog();
            using (SmokeServerHost host = SmokeTls12PolicyServers.StartHelloRequest(fromServer, log))
            {
                SmokeTlsClient client = CreateClient();
                using (SmokeConnection connection = SmokeClient.Connect(SmokeServerHost.Address, host.Port, client))
                {
                    SmokeAssert.Equal("1.2", client.NegotiatedVersion, "version");
                    for (int i = 0; i < 2; i++)
                    {
                        connection.Stream.Write(fromClient, 0, fromClient.Length);
                        SmokeAssert.Equal(fromServer, Read(connection, fromServer.Length), "server message " + (i + 1));
                    }
                }
                AssertServerFinished(host, "");
                SmokeAssert.Equal("data, hello_request sent, alert warning(1) no_renegotiation(100), data, "
                    + "alert warning(1) close_notify(0)", log.ToString(), "what the server saw");
            }
        }

        private static byte[] Read(SmokeConnection connection, int length)
        {
            var buffer = new byte[length];
            int read = 0;
            while (read < length)
            {
                int n = connection.Stream.Read(buffer, read, length - read);
                SmokeAssert.True(n > 0, "connection closed after " + read + " of " + length + " bytes");
                read += n;
            }
            return buffer;
        }

        private static SmokeTlsClient CreateClient() =>
            SmokeClient.CreateClient("localhost", new[] { "http/1.1" }, SmokeTlsAuthentication.AcceptAny());

        private static void AssertServerFinished(SmokeServerHost host, string context)
        {
            Exception error = host.Join();
            SmokeAssert.True(error == null,
                context + "server failed: " + (error == null ? "" : SmokeRunner.Describe(error)));
        }
    }
}
