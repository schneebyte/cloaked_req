defmodule CloakedReq.ConnectProxy do
  @moduledoc false

  # Loopback HTTP CONNECT proxy. It reports each request head to the caller.
  # A CONNECT to 127.0.0.1 on one of the allowed ports gets 200, and the proxy
  # relays bytes to that port, so TLS runs end to end between the client and
  # the fixture through the tunnel. Any other request gets 403 and no upstream
  # connection.

  @spec start([:inet.port_number()]) :: {{:http, String.t(), :inet.port_number(), []}, pid()}
  def start(allowed_ports) when is_list(allowed_ports) do
    caller = self()
    {:ok, listen} = :gen_tcp.listen(0, [:binary, active: false, reuseaddr: true, ip: {127, 0, 0, 1}])
    {:ok, port} = :inet.port(listen)
    pid = spawn_link(fn -> accept_loop(listen, caller, allowed_ports) end)
    :ok = :gen_tcp.controlling_process(listen, pid)
    {{:http, "127.0.0.1", port, []}, pid}
  end

  @spec get_connect(pid(), timeout()) :: binary()
  def get_connect(pid, timeout \\ 5_000) do
    receive do
      {:connect_proxy_request, ^pid, head} -> head
    after
      timeout -> raise "ConnectProxy: timed out waiting for a CONNECT request"
    end
  end

  defp accept_loop(listen, caller, allowed_ports) do
    case :gen_tcp.accept(listen, 10_000) do
      {:ok, client} ->
        proxy = self()
        relay = spawn(fn -> tunnel(client, caller, proxy, allowed_ports) end)
        :ok = :gen_tcp.controlling_process(client, relay)
        send(relay, :go)
        accept_loop(listen, caller, allowed_ports)

      {:error, _reason} ->
        :gen_tcp.close(listen)
    end
  end

  defp tunnel(client, caller, proxy, allowed_ports) do
    receive do
      :go -> :ok
    end

    head = read_head(client, <<>>)
    send(caller, {:connect_proxy_request, proxy, head})

    case allowed_target(head, allowed_ports) do
      {:ok, port} ->
        open_tunnel(client, port)

      :error ->
        _ = :gen_tcp.send(client, "HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\n\r\n")
        :gen_tcp.close(client)
    end
  end

  defp open_tunnel(client, port) do
    with {:ok, upstream} <- :gen_tcp.connect({127, 0, 0, 1}, port, [:binary, active: true]),
         :ok <- :gen_tcp.send(client, "HTTP/1.1 200 Connection Established\r\n\r\n"),
         :ok <- :inet.setopts(client, active: true) do
      relay(client, upstream)
    else
      _error ->
        _ = :gen_tcp.send(client, "HTTP/1.1 502 Bad Gateway\r\ncontent-length: 0\r\n\r\n")
        :gen_tcp.close(client)
    end
  end

  defp allowed_target(head, allowed_ports) do
    with ["CONNECT 127.0.0.1:" <> port, _rest] <- String.split(head, " HTTP/1.1\r\n", parts: 2),
         {port, ""} <- Integer.parse(port),
         true <- port in allowed_ports do
      {:ok, port}
    else
      _other -> :error
    end
  end

  defp relay(client, upstream) do
    receive do
      {:tcp, ^client, data} ->
        forward(upstream, data, client, upstream)

      {:tcp, ^upstream, data} ->
        forward(client, data, client, upstream)

      {:tcp_closed, _socket} ->
        close(client, upstream)
    after
      10_000 -> close(client, upstream)
    end
  end

  # Either side may close first, for example when the client rejects the
  # certificate, so a failed send ends the tunnel instead of the process.
  defp forward(socket, data, client, upstream) do
    case :gen_tcp.send(socket, data) do
      :ok -> relay(client, upstream)
      {:error, _reason} -> close(client, upstream)
    end
  end

  defp close(client, upstream) do
    :gen_tcp.close(client)
    :gen_tcp.close(upstream)
  end

  # A client that leaves early yields a partial head, which is not allowed.
  defp read_head(socket, acc) do
    case :gen_tcp.recv(socket, 0, 5_000) do
      {:ok, chunk} ->
        data = acc <> chunk
        if String.contains?(data, "\r\n\r\n"), do: data, else: read_head(socket, data)

      {:error, _reason} ->
        acc
    end
  end
end
