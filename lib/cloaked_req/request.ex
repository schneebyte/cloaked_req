defmodule CloakedReq.Request do
  @moduledoc """
  Converts a `Req.Request` into the metadata map and body expected by the Rust NIF.

  Validates and normalizes all adapter options (impersonate, timeouts, proxy,
  body size, TLS verification and trust anchors). The metadata map is passed to `CloakedReq.Native`;
  the body is passed as a raw binary.
  """

  import Req.Request, only: [get_option: 2, get_option: 3]

  alias CloakedReq.Error

  @default_max_body_size 10_485_760
  @default_connect_timeout 30_000
  @max_cacertfile_size 1_048_576
  @supported_connect_options [:timeout, :proxy, :proxy_headers]

  @doc """
  Builds a native payload tuple from a `Req.Request`.

  Validates the request (URL scheme, body encoding, adapter options) and returns
  `{:ok, {metadata_map, body_binary}}` or `{:error, %CloakedReq.Error{}}`.
  """
  @spec to_native_payload(Req.Request.t()) :: {:ok, {map(), binary() | nil}} | {:error, Error.t()}
  def to_native_payload(%Req.Request{} = request) do
    with :ok <- validate_into(request),
         :ok <- validate_url(request.url),
         flat_headers = flatten_headers(request.headers),
         {:ok, max_body_size} <-
           normalize_max_body_size(get_option(request, :max_body_size, @default_max_body_size)),
         {:ok, body} <- normalize_body(request.body, max_body_size),
         {:ok, client_options} <- normalize_client_options(request),
         {:ok, receive_timeout} <-
           normalize_receive_timeout(get_option(request, :receive_timeout, 15_000)),
         {:ok, connect_options} <-
           normalize_connect_options(get_option(request, :connect_options, [])),
         {:ok, local_address} <-
           normalize_local_address(get_option(request, :local_address)) do
      {:ok,
       {Map.merge(
          %{
            method: request.method |> Atom.to_string() |> String.upcase(),
            url: URI.to_string(request.url),
            headers: flat_headers,
            receive_timeout_ms: receive_timeout,
            connect_timeout_ms: connect_options.timeout,
            proxy: connect_options.proxy,
            max_body_size_bytes: max_body_size,
            local_address: local_address
          },
          client_options
        ), body}}
    end
  end

  @spec validate_into(Req.Request.t()) :: :ok | {:error, Error.t()}
  defp validate_into(%Req.Request{into: nil}), do: :ok

  defp validate_into(%Req.Request{}) do
    {:error, Error.new(:invalid_request, "streaming into is not supported by CloakedReq adapter")}
  end

  @spec validate_url(URI.t()) :: :ok | {:error, Error.t()}
  defp validate_url(%URI{scheme: scheme, host: host}) when scheme in ["http", "https"] and is_binary(host), do: :ok

  defp validate_url(_uri) do
    {:error, Error.new(:invalid_request, "url must be an absolute http(s) URL")}
  end

  @spec normalize_max_body_size(term()) :: {:ok, pos_integer() | nil} | {:error, Error.t()}
  defp normalize_max_body_size(:unlimited), do: {:ok, nil}
  defp normalize_max_body_size(value) when is_integer(value) and value > 0, do: {:ok, value}

  defp normalize_max_body_size(_value) do
    {:error, Error.new(:invalid_request, "max_body_size must be a positive integer or :unlimited")}
  end

  @spec normalize_body(term(), pos_integer() | nil) :: {:ok, nil | binary()} | {:error, Error.t()}
  defp normalize_body(nil, _max), do: {:ok, nil}

  defp normalize_body(body, max) do
    size = :erlang.iolist_size(body)

    if max && size > max do
      {:error, Error.new(:invalid_request, "request body exceeds max_body_size", %{"size" => size, "limit" => max})}
    else
      {:ok, IO.iodata_to_binary(body)}
    end
  rescue
    ArgumentError ->
      {:error, Error.new(:invalid_request, "request body must be binary or iodata")}
  end

  @spec flatten_headers(map()) :: [{String.t(), binary()}]
  defp flatten_headers(headers) do
    for {name, values} <- headers, value <- values, do: {name, value}
  end

  @doc """
  Normalizes an `:impersonate` profile option to the string the NIF expects.

  Shared by the request bridge and `CloakedReq.Pool`. Returns `{:ok, nil}` for
  no profile, `{:ok, name}` for a profile atom, or an `:invalid_request` error.
  """
  @spec normalize_impersonate(term()) :: {:ok, nil | String.t()} | {:error, Error.t()}
  def normalize_impersonate(nil), do: {:ok, nil}
  def normalize_impersonate(value) when is_atom(value), do: {:ok, Atom.to_string(value)}

  def normalize_impersonate(_value) do
    {:error, Error.new(:invalid_request, "impersonate must be a profile atom")}
  end

  # The options that shape the fingerprint: the profile, whether its default
  # headers are sent, the header order, and TLS verification and trust.
  @spec normalize_client_options(Req.Request.t()) ::
          {:ok,
           %{
             emulation: nil | String.t(),
             default_headers: boolean(),
             header_order: nil | [String.t()],
             insecure_skip_verify: boolean(),
             ca_certs: nil | [binary()]
           }}
          | {:error, Error.t()}
  defp normalize_client_options(request) do
    with {:ok, emulation} <- normalize_impersonate(get_option(request, :impersonate)),
         {:ok, default_headers} <- normalize_default_headers(get_option(request, :default_headers, true)),
         {:ok, header_order} <- normalize_header_order(get_option(request, :header_order)),
         {:ok, insecure_skip_verify} <-
           normalize_insecure_skip_verify(get_option(request, :insecure_skip_verify, false)),
         {:ok, ca_certs} <- normalize_request_cacertfile(request, insecure_skip_verify) do
      {:ok,
       %{
         emulation: emulation,
         default_headers: default_headers,
         header_order: header_order,
         insecure_skip_verify: insecure_skip_verify,
         ca_certs: ca_certs
       }}
    end
  end

  # A pool fixes its trust store when it is built, so a request-level file would be
  # ignored there. Reject the mix instead of trusting different roots than asked.
  @spec normalize_request_cacertfile(Req.Request.t(), boolean()) :: {:ok, nil | [binary()]} | {:error, Error.t()}
  defp normalize_request_cacertfile(request, insecure_skip_verify) do
    case get_option(request, :cacertfile) do
      nil ->
        {:ok, nil}

      path ->
        if get_option(request, :pool) do
          {:error,
           Error.new(
             :invalid_request,
             "cacertfile cannot be combined with pool; build the pool with cacertfile instead"
           )}
        else
          normalize_cacertfile(path, insecure_skip_verify)
        end
    end
  end

  @doc """
  Reads a PEM file of trust anchors and returns its certificates as DER binaries.

  Shared by the request bridge and `CloakedReq.Pool`. Returns `{:ok, nil}` for
  no file. The path must name a regular file of at most 1 MiB that holds one or
  more `CERTIFICATE` blocks and nothing else but whitespace. The path is
  trusted local configuration and must never come from remote input. Any other content,
  such as a private key, explanatory text, or a damaged block, is an error, so
  the trust set is exactly the certificates in the file.
  `insecure_skip_verify: true` disables the verification the file is for, so
  the two cannot be combined. Error details never include the path.
  """
  @spec normalize_cacertfile(term(), boolean()) :: {:ok, nil | [binary()]} | {:error, Error.t()}
  def normalize_cacertfile(nil, _insecure_skip_verify), do: {:ok, nil}

  def normalize_cacertfile(_path, true) do
    {:error, Error.new(:invalid_request, "cacertfile cannot be combined with insecure_skip_verify: true")}
  end

  def normalize_cacertfile(path, false) when is_binary(path) and path != "" do
    with {:ok, pem} <- read_cacertfile(path) do
      decode_ca_certs(pem)
    end
  end

  def normalize_cacertfile(_path, _insecure_skip_verify) do
    {:error, Error.new(:invalid_request, "cacertfile must be a non-empty path string")}
  end

  # Opening a FIFO blocks until a writer appears and a device can be endless,
  # so only a regular file is opened. The open handle must still be that file,
  # and the read stops one byte past the limit. Sobelow flags the open as path
  # traversal: reading the configured path is the option's purpose, and the
  # documentation requires trusted local configuration, never remote input.
  @spec read_cacertfile(String.t()) :: {:ok, binary()} | {:error, Error.t()}
  # sobelow_skip ["Traversal.FileModule"]
  defp read_cacertfile(path) do
    with {:ok, %File.Stat{type: :regular} = stat} <- stat_cacertfile(path),
         {:ok, data} <- File.open(path, [:read, :binary], &read_opened_cacertfile(&1, stat)) do
      data
    else
      {:ok, %File.Stat{}} -> {:error, Error.new(:invalid_request, "cacertfile must be a regular file")}
      {:error, reason} -> cacertfile_read_error(reason)
    end
  end

  @spec stat_cacertfile(String.t()) :: {:ok, File.Stat.t()} | {:error, term()}
  defp stat_cacertfile(path) do
    File.stat(path)
  rescue
    # A path with a NUL byte.
    ArgumentError -> {:error, :einval}
  end

  @spec read_opened_cacertfile(File.io_device(), File.Stat.t()) :: {:ok, binary()} | {:error, Error.t()}
  defp read_opened_cacertfile(device, stat) do
    with {:ok, info} <- :file.read_file_info(device),
         :ok <- check_same_file(File.Stat.from_record(info), stat),
         data when is_binary(data) <- IO.binread(device, @max_cacertfile_size + 1) do
      if byte_size(data) > @max_cacertfile_size do
        {:error, Error.new(:invalid_request, "cacertfile exceeds the size limit", %{"limit" => @max_cacertfile_size})}
      else
        {:ok, data}
      end
    else
      :eof -> {:ok, ""}
      {:error, %Error{}} = error -> error
      {:error, reason} -> cacertfile_read_error(reason)
    end
  end

  # The path can be replaced between the stat and the open.
  @spec check_same_file(File.Stat.t(), File.Stat.t()) :: :ok | {:error, Error.t()}
  defp check_same_file(%File.Stat{type: :regular, inode: inode, major_device: device}, %File.Stat{
         inode: inode,
         major_device: device
       }), do: :ok

  defp check_same_file(_opened, _stat) do
    {:error, Error.new(:invalid_request, "cacertfile changed while it was opened")}
  end

  @spec cacertfile_read_error(term()) :: {:error, Error.t()}
  defp cacertfile_read_error(reason) do
    {:error, Error.new(:invalid_request, "cacertfile cannot be read", %{"reason" => inspect(reason)})}
  end

  @pem_certificate ~r/-----BEGIN CERTIFICATE-----\r?\n([A-Za-z0-9+\/=\r\n]*?)-----END CERTIFICATE-----/
  @pem_whitespace ~r/\A[ \t\r\n]*\z/

  # A strict reading of RFC 7468: complete CERTIFICATE blocks, whitespace
  # between them, and nothing else. The NIF then parses each DER certificate
  # and fails on any that does not parse.
  @spec decode_ca_certs(binary()) :: {:ok, [binary()]} | {:error, Error.t()}
  defp decode_ca_certs(pem) do
    bodies = Regex.scan(@pem_certificate, pem, capture: :all_but_first)
    rest = Regex.replace(@pem_certificate, pem, "")

    cond do
      not Regex.match?(@pem_whitespace, rest) ->
        {:error, Error.new(:invalid_request, "cacertfile must contain only PEM certificates")}

      bodies == [] ->
        {:error, Error.new(:invalid_request, "cacertfile contains no PEM certificates")}

      true ->
        decode_pem_bodies(bodies)
    end
  end

  @spec decode_pem_bodies([[binary()]], [binary()]) :: {:ok, [binary()]} | {:error, Error.t()}
  defp decode_pem_bodies(bodies, ders \\ [])
  defp decode_pem_bodies([], ders), do: {:ok, Enum.reverse(ders)}

  defp decode_pem_bodies([[body] | bodies], ders) do
    with {:ok, der} <- body |> String.replace(["\r", "\n"], "") |> Base.decode64(),
         true <- der_sequence?(der) do
      decode_pem_bodies(bodies, [der | ders])
    else
      _invalid -> {:error, Error.new(:invalid_request, "cacertfile contains an invalid PEM certificate")}
    end
  end

  # One DER SEQUENCE with no trailing bytes: a certificate parser reads the
  # first element and would ignore anything after it.
  @spec der_sequence?(binary()) :: boolean()
  defp der_sequence?(<<0x30, length, content::binary>>) when length < 0x80, do: byte_size(content) == length

  defp der_sequence?(<<0x30, prefix, rest::binary>>) when prefix in 0x81..0x83 do
    size = prefix - 0x80

    case rest do
      <<length::size(^size)-unit(8), content::binary>> when length >= 0x80 -> byte_size(content) == length
      _short -> false
    end
  end

  defp der_sequence?(_der), do: false

  @spec normalize_default_headers(term()) :: {:ok, boolean()} | {:error, Error.t()}
  defp normalize_default_headers(value) when is_boolean(value), do: {:ok, value}

  defp normalize_default_headers(_value) do
    {:error, Error.new(:invalid_request, "default_headers must be a boolean")}
  end

  # Lowercases the names, like the names Req stores.
  @spec normalize_header_order(term()) :: {:ok, nil | [String.t()]} | {:error, Error.t()}
  defp normalize_header_order(nil), do: {:ok, nil}

  defp normalize_header_order(names) when is_list(names) do
    if Enum.all?(names, &header_name?/1) do
      {:ok, Enum.map(names, &String.downcase/1)}
    else
      {:error, Error.new(:invalid_request, "header_order must be a list of header names")}
    end
  end

  defp normalize_header_order(_value) do
    {:error, Error.new(:invalid_request, "header_order must be a list of header names")}
  end

  # RFC 9110 token. wreq drops a name it cannot parse from the order without an error.
  @spec header_name?(term()) :: boolean()
  defp header_name?(name), do: is_binary(name) and name =~ ~r/\A[!#$%&'*+\-.^_`|~0-9A-Za-z]+\z/

  @spec normalize_receive_timeout(term()) :: {:ok, pos_integer()} | {:error, Error.t()}
  defp normalize_receive_timeout(value) when is_integer(value) and value > 0, do: {:ok, value}

  defp normalize_receive_timeout(_value) do
    {:error, Error.new(:invalid_request, "receive_timeout must be a positive integer")}
  end

  @spec normalize_connect_options(term()) ::
          {:ok, %{timeout: pos_integer(), proxy: nil | map()}} | {:error, Error.t()}
  defp normalize_connect_options(nil), do: {:ok, %{timeout: @default_connect_timeout, proxy: nil}}

  defp normalize_connect_options(options) when is_list(options) do
    if Keyword.keyword?(options) do
      with :ok <- validate_connect_option_keys(options),
           {:ok, timeout} <- normalize_connect_timeout(Keyword.get(options, :timeout, @default_connect_timeout)),
           {:ok, proxy} <- normalize_proxy(Keyword.get(options, :proxy), Keyword.get(options, :proxy_headers, [])) do
        {:ok, %{timeout: timeout, proxy: proxy}}
      end
    else
      {:error, Error.new(:invalid_request, "connect_options must be a keyword list")}
    end
  end

  defp normalize_connect_options(_value) do
    {:error, Error.new(:invalid_request, "connect_options must be a keyword list")}
  end

  @spec validate_connect_option_keys(keyword()) :: :ok | {:error, Error.t()}
  defp validate_connect_option_keys(options) do
    unsupported =
      options
      |> Keyword.keys()
      |> Enum.uniq()
      |> Enum.reject(&(&1 in @supported_connect_options))

    case unsupported do
      [] ->
        :ok

      keys ->
        names = Enum.map_join(keys, ", ", &inspect/1)
        {:error, Error.new(:invalid_request, "unsupported connect_options for CloakedReq adapter: #{names}")}
    end
  end

  @doc """
  Normalizes a positive-integer connect timeout in milliseconds.

  Shared by the request bridge and `CloakedReq.Pool`; `field` names the option
  in the error message so each caller reports its own option name.
  """
  @spec normalize_connect_timeout(term(), String.t()) :: {:ok, pos_integer()} | {:error, Error.t()}
  def normalize_connect_timeout(value, field \\ "connect_options timeout")

  def normalize_connect_timeout(value, _field) when is_integer(value) and value > 0, do: {:ok, value}

  def normalize_connect_timeout(_value, field) do
    {:error, Error.new(:invalid_request, "#{field} must be a positive integer")}
  end

  @spec normalize_proxy(term(), term()) :: {:ok, nil | map()} | {:error, Error.t()}
  defp normalize_proxy(nil, []), do: {:ok, nil}

  defp normalize_proxy(nil, _headers) do
    {:error, Error.new(:invalid_request, "connect_options proxy_headers require proxy")}
  end

  defp normalize_proxy({scheme, host, port, []}, headers)
       when scheme in [:http, :https] and is_binary(host) and is_integer(port) and port > 0 do
    host = if String.contains?(host, ":") and not String.starts_with?(host, "["), do: "[#{host}]", else: host

    with {:ok, proxy_headers} <- normalize_proxy_headers(headers) do
      {:ok, %{url: "#{scheme}://#{host}:#{port}", headers: proxy_headers}}
    end
  end

  defp normalize_proxy({_scheme, _host, _port, _opts}, _headers) do
    {:error, Error.new(:invalid_request, "connect_options proxy options are not supported by CloakedReq adapter")}
  end

  defp normalize_proxy(_value, _headers) do
    {:error, Error.new(:invalid_request, "connect_options proxy must be {:http | :https, host, port, []}")}
  end

  @spec normalize_proxy_headers(term()) :: {:ok, [{String.t(), binary()}]} | {:error, Error.t()}
  defp normalize_proxy_headers(headers) when is_list(headers) do
    if Enum.all?(headers, &match?({name, value} when is_binary(name) and is_binary(value), &1)) do
      {:ok, headers}
    else
      {:error, Error.new(:invalid_request, "connect_options proxy_headers must be binary header pairs")}
    end
  end

  defp normalize_proxy_headers(_headers) do
    {:error, Error.new(:invalid_request, "connect_options proxy_headers must be a list")}
  end

  @doc """
  Normalizes the `:insecure_skip_verify` option to a boolean.

  Shared by the request bridge and `CloakedReq.Pool`. Returns `{:ok, boolean}`
  or an `:invalid_request` error.
  """
  @spec normalize_insecure_skip_verify(term()) :: {:ok, boolean()} | {:error, Error.t()}
  def normalize_insecure_skip_verify(value) when is_boolean(value), do: {:ok, value}

  def normalize_insecure_skip_verify(_value) do
    {:error, Error.new(:invalid_request, "insecure_skip_verify must be a boolean")}
  end

  @spec normalize_local_address(term()) :: {:ok, nil | String.t()} | {:error, Error.t()}
  defp normalize_local_address(nil), do: {:ok, nil}

  defp normalize_local_address(addr) when is_tuple(addr), do: ntoa_to_string(addr)

  # :inet.parse_address/1 accepts an IPv6 scope such as "%eth0" and drops it, so reject it here.
  defp normalize_local_address(value) when is_binary(value) do
    with false <- String.contains?(value, "%"),
         {:ok, addr} <- value |> String.to_charlist() |> :inet.parse_address() do
      ntoa_to_string(addr)
    else
      _ -> {:error, Error.new(:invalid_request, "local_address is not a valid IP address")}
    end
  end

  defp normalize_local_address(_value) do
    {:error, Error.new(:invalid_request, "local_address must be an IP address string or tuple")}
  end

  @spec ntoa_to_string(tuple()) :: {:ok, String.t()} | {:error, Error.t()}
  defp ntoa_to_string(addr) do
    case :inet.ntoa(addr) do
      {:error, _} -> {:error, Error.new(:invalid_request, "local_address is not a valid IP address")}
      charlist -> {:ok, List.to_string(charlist)}
    end
  end
end
