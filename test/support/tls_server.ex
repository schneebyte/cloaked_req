defmodule CloakedReq.TlsServer do
  @moduledoc false

  # Loopback HTTPS/1.1 server. It serves every connection with one canned
  # response until the test ends, so one server can face several clients with
  # different trust. A failed handshake is reported to the caller, not raised.

  @spec start(keyword(), iodata()) :: {String.t(), pid()}
  def start(server_config, response) when is_list(server_config) do
    caller = self()

    {:ok, listen} =
      :ssl.listen(0, [
        :binary,
        ip: {127, 0, 0, 1},
        active: false,
        reuseaddr: true,
        versions: [:"tlsv1.3", :"tlsv1.2"],
        # Rejected handshakes are expected; the caller gets them as messages.
        log_level: :none,
        cert: Keyword.fetch!(server_config, :cert),
        key: Keyword.fetch!(server_config, :key)
      ])

    {:ok, {_address, port}} = :ssl.sockname(listen)
    pid = spawn_link(fn -> accept_loop(listen, caller, response) end)
    :ok = :ssl.controlling_process(listen, pid)
    {"https://127.0.0.1:#{port}/", pid}
  end

  @spec port(String.t()) :: :inet.port_number()
  def port(url), do: URI.parse(url).port

  defp accept_loop(listen, caller, response) do
    case :ssl.transport_accept(listen, 10_000) do
      {:ok, socket} ->
        serve(socket, caller, response)
        accept_loop(listen, caller, response)

      {:error, _reason} ->
        :ssl.close(listen)
    end
  end

  defp serve(socket, caller, response) do
    case :ssl.handshake(socket, 5_000) do
      {:ok, socket} ->
        request = read_head(socket, <<>>)
        send(caller, {:tls_server_request, self(), request})
        _ = :ssl.send(socket, response)
        :ssl.close(socket)

      {:error, reason} ->
        send(caller, {:tls_server_handshake_error, self(), reason})
    end
  end

  defp read_head(socket, acc) do
    case :ssl.recv(socket, 0, 5_000) do
      {:ok, chunk} ->
        data = acc <> chunk
        if String.contains?(data, "\r\n\r\n"), do: data, else: read_head(socket, data)

      {:error, _reason} ->
        acc
    end
  end
end
