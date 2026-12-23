defmodule AttestoPhoenix.Callback do
  @moduledoc """
  Invocation of configured callbacks in the forms accepted throughout the
  library.

  A callback supplied to `AttestoPhoenix.Config` (and to the plugs and
  controllers built on it) may be expressed as a bare anonymous/captured
  function, a `{module, function}` pair, or a `{module, function, extra_args}`
  tuple whose trailing arguments follow the per-call arguments. This module is
  the single place that resolves those forms; it carries no policy of its own.
  """

  @type callback :: function() | {module(), atom()} | {module(), atom(), [any()]}

  @doc """
  Invoke `callback` with `args`.

  For the `{module, function, extra_args}` form the `extra_args` are appended
  after `args`, matching `AttestoPhoenix.Config`'s `callback` type.
  """
  @spec invoke(callback(), [any()]) :: any()
  def invoke(fun, args) when is_function(fun) and is_list(args), do: apply(fun, args)

  def invoke({module, fun}, args) when is_atom(module) and is_atom(fun) and is_list(args), do: apply(module, fun, args)

  def invoke({module, fun, extra}, args) when is_atom(module) and is_atom(fun) and is_list(extra) and is_list(args),
    do: apply(module, fun, args ++ extra)

  @doc """
  Invoke a `:send_error` transport hook and halt the connection it returns.

  A refusal is final whether or not the host's hook calls `Plug.Conn.halt/1`:
  the plugs tell a refused request from an accepted one by the halted
  connection. A hook that returns something other than a `Plug.Conn` raises.
  """
  @spec invoke_send_error(callback(), [any()]) :: Plug.Conn.t()
  def invoke_send_error(callback, args) when is_list(args) do
    case invoke(callback, args) do
      %Plug.Conn{} = conn ->
        Plug.Conn.halt(conn)

      _other ->
        raise ArgumentError, "#{inspect(__MODULE__)}: :send_error callback must return a Plug.Conn"
    end
  end

  @doc """
  Invoke `callback` with `args`, returning `default` when `callback` is `nil`.
  """
  @spec invoke(callback() | nil, [any()], any()) :: any()
  def invoke(nil, _args, default), do: default
  def invoke(callback, args, _default), do: invoke(callback, args)

  @doc """
  Invoke a configured boolean policy callback with an explicit absent-callback
  default.

  A configured callback must return exactly `true` or `false`. Any other value
  is an integration or storage fault and raises without including that value in
  the exception message.
  """
  @spec invoke_boolean(callback() | nil, [any()], boolean(), atom()) :: boolean()
  def invoke_boolean(nil, _args, default, _name) when is_boolean(default), do: default

  def invoke_boolean(callback, args, _default, name) when is_list(args) and is_atom(name) do
    case invoke(callback, args) do
      true ->
        true

      false ->
        false

      _unexpected ->
        raise ArgumentError,
              "#{inspect(__MODULE__)}: #{inspect(name)} callback must return true or false"
    end
  end

  @doc """
  Adapt a configured `callback` (any accepted form) into a plain 2-arity
  function.

  A DPoP replay-check callback (`(jti, ttl_seconds) -> :ok | {:error, term}`)
  is handed to `Attesto.DPoP.verify_proof/2`, which requires a literal 2-arity
  function (or `nil`) and rejects a `{module, function}` / `{module, function,
  extra_args}` tuple. A host cannot put an anonymous function in config, so it
  configures `:replay_check` as an MFA tuple; this wraps any callback form in a
  closure that routes through `invoke/2`, so the core verifier always receives
  the bare function it demands. A callback that is already a function is wrapped
  transparently.
  """
  @spec to_fun2(callback()) :: (any(), any() -> any())
  def to_fun2(callback), do: fn a, b -> invoke(callback, [a, b]) end

  @doc """
  The 1-arity sibling of `to_fun2/1`.

  `Attesto.Plug.Authenticate`'s `:cert_der` option requires a literal
  `(conn -> der | nil)` function and rejects an MFA tuple, but a host configures
  `:cert_der` as a `{module, function}` callback. This wraps any callback form in
  a closure that routes through `invoke/2`, so the core plug always receives the
  bare function it demands.
  """
  @deprecated "Use a closure around invoke/2; to_fun1/1 will be removed in AttestoPhoenix 7.0"
  @spec to_fun1(callback()) :: (any() -> any())
  def to_fun1(callback), do: fn a -> invoke(callback, [a]) end

  @doc """
  Read a configured callback off the config struct by `key`.

  This is the single reader the controllers, plugs, and core modules share for
  pulling a host callback out of `%AttestoPhoenix.Config{}` (or any struct/map
  carrying it). An absent key reads as `nil`, matching the fail-closed
  resolution used throughout the library; the value is otherwise returned
  unchanged. The return type is deliberately `any()` because the same reader
  is also used for module-valued store keys, not only executable callbacks.
  It carries no policy.
  """
  @spec config_callback(map(), atom()) :: any()
  def config_callback(config, key) when is_map(config) and is_atom(key), do: map_value(config, key)

  # Runtime data can be broader than a struct or dependency's declared success
  # type. Keep defensive boundary clauses reachable without changing the value.
  @doc false
  @spec map_value(map(), atom()) :: any()
  def map_value(map, key) when is_map(map) and is_atom(key), do: Map.get(map, key)

  @doc """
  Read a boolean policy flag off the config struct by `key`.

  An absent or non-boolean value reads as `false` (fail closed: a flag the host
  did not set never turns a control on).
  """
  @spec config_flag(map(), atom()) :: boolean()
  def config_flag(config, key) when is_map(config) and is_atom(key), do: Map.get(config, key) == true
end
