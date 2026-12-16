defmodule CloakedReq.CacertfileTest do
  # Covers :cacertfile on requests and pools against loopback TLS servers whose
  # certificates come from test CAs generated here: trust, distrust, hostname
  # checks, trust isolation between clients, CONNECT tunnels, and rejection of
  # invalid or ambiguous configuration. Nothing leaves the loopback interface.

  use ExUnit.Case, async: true

  alias CloakedReq.AdapterError
  alias CloakedReq.ConnectProxy
  alias CloakedReq.Error
  alias CloakedReq.Pool
  alias CloakedReq.TestServer
  alias CloakedReq.TlsServer

  @loopback_san {:Extension, {2, 5, 29, 17}, false, [{:iPAddress, <<127, 0, 0, 1>>}]}
  @other_name_san {:Extension, {2, 5, 29, 17}, false, [{:dNSName, ~c"other.invalid"}]}
  # OTP's default is ecdsa-with-SHA1, which TLS 1.3 clients refuse.
  @key_options [key: {:namedCurve, :secp256r1}, digest: :sha256]

  setup_all do
    dir = Path.join(System.tmp_dir!(), "cloaked_req_cacertfile_#{System.unique_integer([:positive])}")
    File.mkdir_p!(dir)
    on_exit(fn -> File.rm_rf!(dir) end)

    root_a = :public_key.pkix_test_root_cert(~c"cloaked_req test root A", @key_options)
    root_b = :public_key.pkix_test_root_cert(~c"cloaked_req test root B", @key_options)

    ca_a = write_pem(dir, "ca_a.pem", [root_a.cert])
    ca_b = write_pem(dir, "ca_b.pem", [root_b.cert])

    %{
      dir: dir,
      ca_a: ca_a,
      ca_b: ca_b,
      ca_both: write_pem(dir, "ca_both.pem", [root_b.cert, root_a.cert]),
      server_a: server_config(root_a, @loopback_san),
      server_b: server_config(root_b, @loopback_san),
      server_a_other_name: server_config(root_a, @other_name_san),
      root_a: root_a
    }
  end

  defp server_config(root, san) do
    data =
      :public_key.pkix_test_data(%{
        server_chain: %{root: root, intermediates: [], peer: [extensions: [san]] ++ @key_options},
        client_chain: %{root: root, intermediates: [], peer: @key_options}
      })

    Keyword.take(data[:server_config], [:cert, :key])
  end

  defp write_pem(dir, name, ders) do
    path = Path.join(dir, name)
    File.write!(path, pem(ders))
    path
  end

  defp pem(ders), do: ders |> Enum.map(&{:Certificate, &1, :not_encrypted}) |> :public_key.pem_encode()

  defp start_server(config) do
    TlsServer.start(config, TestServer.build_response(200, [{"content-type", "text/plain"}], "trusted"))
  end

  defp get(url, options) do
    [url: url, retry: false]
    |> Req.new()
    |> CloakedReq.attach(options)
    |> Req.request()
  end

  defp assert_trusted(url, options) do
    assert {:ok, %Req.Response{status: 200, body: "trusted"}} = get(url, options)
  end

  defp assert_untrusted(url, options) do
    assert {:error, %AdapterError{error: %Error{type: :transport_error, details: details}}} = get(url, options)
    assert details["debug"] =~ "CERTIFICATE_VERIFY_FAILED"
  end

  defp assert_invalid(result, message) do
    assert {:error, %AdapterError{error: %Error{type: :invalid_request, message: ^message}}} = result
  end

  # -------------------------------------------------------------------
  # Single requests
  # -------------------------------------------------------------------

  describe "a request with :cacertfile" do
    test "trusts a server whose chain leads to a root in the file", ctx do
      {url, _server} = start_server(ctx.server_a)
      assert_trusted(url, cacertfile: ctx.ca_a)
    end

    test "trusts each root of a bundle", ctx do
      {url_a, _server_a} = start_server(ctx.server_a)
      {url_b, _server_b} = start_server(ctx.server_b)
      assert_trusted(url_a, cacertfile: ctx.ca_both)
      assert_trusted(url_b, cacertfile: ctx.ca_both)
    end

    test "keeps the profile and its TLS fingerprint", ctx do
      {url, server} = start_server(ctx.server_a)
      assert_trusted(url, cacertfile: ctx.ca_a, impersonate: :chrome_136)
      assert_receive {:tls_server_request, ^server, request}
      assert request =~ "Chrome/136.0.0.0"
    end

    test "rejects a server from another CA", ctx do
      {url, _server} = start_server(ctx.server_b)
      assert_untrusted(url, cacertfile: ctx.ca_a)
    end

    test "rejects a certificate for another name from the trusted CA", ctx do
      {url, _server} = start_server(ctx.server_a_other_name)
      assert_untrusted(url, cacertfile: ctx.ca_a)
    end
  end

  test "the default roots do not trust a private CA", ctx do
    {url, _server} = start_server(ctx.server_a)
    assert_untrusted(url, [])
  end

  # -------------------------------------------------------------------
  # Isolation
  # -------------------------------------------------------------------

  describe "isolation" do
    test "a request's roots never reach a later request without them", ctx do
      {url, _server} = start_server(ctx.server_a)

      for options <- [[], [impersonate: :chrome_136]] do
        assert_trusted(url, [cacertfile: ctx.ca_a] ++ options)
        assert_untrusted(url, options)
        assert_untrusted(url, [cacertfile: ctx.ca_b] ++ options)
        assert_trusted(url, [cacertfile: ctx.ca_a] ++ options)
        assert_untrusted(url, options)
      end
    end

    test "a cached default client does not serve a request with roots", ctx do
      {url, _server} = start_server(ctx.server_a)
      assert_untrusted(url, connect_options: [timeout: 29_999])
      assert_trusted(url, cacertfile: ctx.ca_a, connect_options: [timeout: 29_999])
    end

    test "pools with different roots stay apart", ctx do
      {url, _server} = start_server(ctx.server_a)
      pool_a = Pool.new!(cacertfile: ctx.ca_a)
      pool_b = Pool.new!(cacertfile: ctx.ca_b)
      pool_default = Pool.new!()

      assert_trusted(url, pool: pool_a)
      assert_untrusted(url, pool: pool_b)
      assert_untrusted(url, pool: pool_default)
      assert_untrusted(url, [])
      assert_trusted(url, pool: pool_a)
    end

    test "a pool keeps its roots when a request asks to skip verification", ctx do
      {url_b, _server} = start_server(ctx.server_b)
      pool_a = Pool.new!(cacertfile: ctx.ca_a)
      assert_untrusted(url_b, pool: pool_a, insecure_skip_verify: true)
    end

    test "a pool reads its file once, when it is built", ctx do
      path = Path.join(ctx.dir, "rotating.pem")
      File.cp!(ctx.ca_a, path)
      pool = Pool.new!(cacertfile: path)
      File.cp!(ctx.ca_b, path)

      {url_a, _server_a} = start_server(ctx.server_a)
      {url_b, _server_b} = start_server(ctx.server_b)
      assert_trusted(url_a, pool: pool)
      assert_untrusted(url_b, pool: pool)
    end

    test "a pool with roots still checks the hostname", ctx do
      {url, _server} = start_server(ctx.server_a_other_name)
      assert_untrusted(url, pool: Pool.new!(cacertfile: ctx.ca_a, impersonate: :chrome_136))
    end
  end

  # -------------------------------------------------------------------
  # Proxies
  # -------------------------------------------------------------------

  describe "through an HTTP CONNECT proxy" do
    test "a request verifies the target with its roots", ctx do
      {url, _server} = start_server(ctx.server_a)
      {proxy, proxy_pid} = ConnectProxy.start([TlsServer.port(url)])

      assert_trusted(url, cacertfile: ctx.ca_a, connect_options: [proxy: proxy])
      assert ConnectProxy.get_connect(proxy_pid) =~ "CONNECT 127.0.0.1:#{TlsServer.port(url)} HTTP/1.1"
    end

    test "a pool verifies the target with its roots", ctx do
      {url, _server} = start_server(ctx.server_a)
      {proxy, proxy_pid} = ConnectProxy.start([TlsServer.port(url)])

      assert_trusted(url, pool: Pool.new!(cacertfile: ctx.ca_a), connect_options: [proxy: proxy])
      assert ConnectProxy.get_connect(proxy_pid) =~ "CONNECT 127.0.0.1:#{TlsServer.port(url)} HTTP/1.1"
    end

    test "the tunnel does not bypass verification", ctx do
      {url_b, _server_b} = start_server(ctx.server_b)
      {url_other, _server_other} = start_server(ctx.server_a_other_name)
      {proxy, _proxy_pid} = ConnectProxy.start([TlsServer.port(url_b), TlsServer.port(url_other)])

      assert_untrusted(url_b, cacertfile: ctx.ca_a, connect_options: [proxy: proxy])
      assert_untrusted(url_other, cacertfile: ctx.ca_a, connect_options: [proxy: proxy])
      assert_untrusted(url_b, pool: Pool.new!(cacertfile: ctx.ca_a), connect_options: [proxy: proxy])
    end

    test "the test proxy refuses a target other than its fixture", ctx do
      {url, _server} = start_server(ctx.server_a)
      {proxy, proxy_pid} = ConnectProxy.start([TlsServer.port(url) + 1])

      assert {:error, %AdapterError{error: %Error{type: :proxy_connect_error, details: %{"status" => 403}}}} =
               get(url, cacertfile: ctx.ca_a, connect_options: [proxy: proxy])

      assert ConnectProxy.get_connect(proxy_pid) =~ "CONNECT 127.0.0.1:#{TlsServer.port(url)} HTTP/1.1"
    end

    test "a CONNECT rejection stays a structured proxy error", ctx do
      response = TestServer.build_response(407, [{"proxy-authenticate", "Basic"}], "")

      for options <- [[cacertfile: ctx.ca_a], [pool: Pool.new!(cacertfile: ctx.ca_a)]] do
        {proxy_url, proxy_server} = TestServer.start(response: response)
        proxy_uri = URI.parse(proxy_url)
        proxy = [proxy: {:http, proxy_uri.host, proxy_uri.port, []}]

        assert {:error, %AdapterError{error: %Error{type: :proxy_connect_error, details: details}}} =
                 get("https://127.0.0.1:9/", [connect_options: proxy] ++ options)

        assert details["status"] == 407
        assert details["kind"] == "authentication_required"
        assert details["headers"]["proxy-authenticate"] == ["Basic"]
        assert TestServer.get_request(proxy_server) =~ "CONNECT 127.0.0.1:9 HTTP/1.1"
      end
    end
  end

  # -------------------------------------------------------------------
  # Configuration errors
  # -------------------------------------------------------------------

  describe "configuration errors" do
    test "cacertfile with insecure_skip_verify: true is rejected", ctx do
      message = "cacertfile cannot be combined with insecure_skip_verify: true"
      assert_invalid(get("https://127.0.0.1:9/", cacertfile: ctx.ca_a, insecure_skip_verify: true), message)

      assert {:error, %Error{type: :invalid_request, message: ^message}} =
               Pool.new(cacertfile: ctx.ca_a, insecure_skip_verify: true)
    end

    test "a request cacertfile with a pool is rejected, even one matching the pool", ctx do
      pool = Pool.new!(cacertfile: ctx.ca_a)
      message = "cacertfile cannot be combined with pool; build the pool with cacertfile instead"
      assert_invalid(get("https://127.0.0.1:9/", pool: pool, cacertfile: ctx.ca_a), message)
      assert_invalid(get("https://127.0.0.1:9/", pool: Pool.new!(), cacertfile: ctx.ca_a), message)
    end

    test "an explicit nil cacertfile means the default roots", ctx do
      {url, _server} = start_server(ctx.server_a)
      assert_trusted(url, pool: Pool.new!(cacertfile: ctx.ca_a), cacertfile: nil)
      assert_untrusted(url, cacertfile: nil)
      assert {:ok, %Pool{}} = Pool.new(cacertfile: nil)
    end

    test "a path that is not a non-empty string is rejected" do
      for value <- ["", ~c"/etc/ssl/cert.pem", 123, :file] do
        assert_invalid(get("https://127.0.0.1:9/", cacertfile: value), "cacertfile must be a non-empty path string")

        assert {:error, %Error{message: "cacertfile must be a non-empty path string"}} =
                 Pool.new(cacertfile: value)
      end
    end

    test "a missing file is rejected without its path in the error", ctx do
      path = Path.join(ctx.dir, "missing.pem")

      assert {:error, %AdapterError{error: %Error{message: "cacertfile cannot be read", details: details}}} =
               get("https://127.0.0.1:9/", cacertfile: path)

      assert details == %{"reason" => ":enoent"}
      refute inspect(details) =~ ctx.dir
      assert {:error, %Error{message: "cacertfile cannot be read"}} = Pool.new(cacertfile: path)
      assert {:error, %Error{message: "cacertfile cannot be read"}} = Pool.new(cacertfile: "a\0b")
    end

    test "a directory, a FIFO, and a device are rejected without opening them", ctx do
      fifo = Path.join(ctx.dir, "fifo.pem")
      # mkfifo needs nothing from the test environment.
      {_output, 0} = System.cmd("mkfifo", [fifo], env: %{"LD_PRELOAD" => nil, "LD_LIBRARY_PATH" => nil})

      for path <- [ctx.dir, fifo, "/dev/zero"] do
        assert_invalid(get("https://127.0.0.1:9/", cacertfile: path), "cacertfile must be a regular file")
        assert {:error, %Error{message: "cacertfile must be a regular file"}} = Pool.new(cacertfile: path)
      end
    end

    test "a file over 1 MiB is rejected", ctx do
      path = Path.join(ctx.dir, "large.pem")
      File.write!(path, [File.read!(ctx.ca_a), :binary.copy("\n", 1_048_576)])

      assert {:error, %AdapterError{error: %Error{message: "cacertfile exceeds the size limit", details: details}}} =
               get("https://127.0.0.1:9/", cacertfile: path)

      assert details == %{"limit" => 1_048_576}
    end

    test "content other than certificate blocks and whitespace is rejected", ctx do
      cert = File.read!(ctx.ca_a)
      key = :public_key.pem_encode([:public_key.pem_entry_encode(:ECPrivateKey, ctx.root_a.key)])

      [cert_body] =
        Regex.run(~r/-----BEGIN CERTIFICATE-----\n(.*)-----END CERTIFICATE-----/s, cert, capture: :all_but_first)

      cases = [
        {"empty", "", "cacertfile contains no PEM certificates"},
        {"blank", " \n\t\r\n", "cacertfile contains no PEM certificates"},
        {"text", "not a certificate\n", "cacertfile must contain only PEM certificates"},
        {"private key", key, "cacertfile must contain only PEM certificates"},
        {"certificate and key", cert <> key, "cacertfile must contain only PEM certificates"},
        {"comment beside a certificate", "# root A\n" <> cert, "cacertfile must contain only PEM certificates"},
        {"text after END", String.replace(cert, "-----END CERTIFICATE-----", "-----END CERTIFICATE-----x"),
         "cacertfile must contain only PEM certificates"},
        {"unterminated block after a certificate", cert <> "-----BEGIN CERTIFICATE-----\n" <> cert_body,
         "cacertfile must contain only PEM certificates"},
        {"other label", String.replace(cert, "CERTIFICATE", "TRUSTED CERTIFICATE"),
         "cacertfile must contain only PEM certificates"},
        {"bad base64", "-----BEGIN CERTIFICATE-----\nMIIB*\n-----END CERTIFICATE-----\n",
         "cacertfile must contain only PEM certificates"},
        {"bad padding", "-----BEGIN CERTIFICATE-----\nMIIBA\n-----END CERTIFICATE-----\n",
         "cacertfile contains an invalid PEM certificate"},
        {"not a DER sequence", pem([<<1, 2, 3>>]), "cacertfile contains an invalid PEM certificate"},
        {"trailing DER bytes", pem([ctx.root_a.cert <> <<0>>]), "cacertfile contains an invalid PEM certificate"},
        {"binary garbage", <<0xFF, 0xFE, 0, 1>>, "cacertfile must contain only PEM certificates"}
      ]

      for {name, content, message} <- cases do
        path = Path.join(ctx.dir, "case.pem")
        File.write!(path, content)

        assert {:error, %AdapterError{error: %Error{type: :invalid_request, message: ^message}}} =
                 get("https://127.0.0.1:9/", cacertfile: path),
               name

        assert {:error, %Error{type: :invalid_request, message: ^message}} = Pool.new(cacertfile: path), name
      end
    end

    test "a DER SEQUENCE that is no certificate fails in the native parser, also beside a valid one", ctx do
      for ders <- [[<<0x30, 0x03, 0x02, 0x01, 0x01>>], [ctx.root_a.cert, <<0x30, 0x03, 0x02, 0x01, 0x01>>]] do
        path = write_pem(ctx.dir, "not_a_certificate.pem", ders)

        assert_invalid(get("https://127.0.0.1:9/", cacertfile: path), "invalid cacertfile certificate")
        assert {:error, %Error{message: "invalid cacertfile certificate"}} = Pool.new(cacertfile: path)
      end
    end

    test "CRLF line endings are accepted", ctx do
      path = Path.join(ctx.dir, "crlf.pem")
      File.write!(path, ctx.ca_a |> File.read!() |> String.replace("\n", "\r\n"))
      {url, _server} = start_server(ctx.server_a)
      assert_trusted(url, cacertfile: path)
    end
  end
end
