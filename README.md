# adgredi

You probably want to use `masscan` + `nmap` instead of the Dart script in this
repo.

## 1. Find open `25565/tcp` ports with `masscan`

Create `exclude.conf` to skip private and reserved ranges:

```text
10.0.0.0/8
127.0.0.0/8
169.254.0.0/16
172.16.0.0/12
192.168.0.0/16
```

Run `masscan` against your target range:

```bash
sudo masscan 10.0.0.0-199.255.255.255 -p25565 --rate 100000 \
  --excludefile exclude.conf -oL open.txt
```

## 2. Create `mc-ping.nse`

This Nmap script tries the modern Server List Ping (Java 1.7.2+) first and falls
back to the legacy `MC|PingHost` ping (Java Beta 1.8 through 1.6.4):

```lua
local shortport = require "shortport"

portrule = shortport.port_or_service(25565, "minecraft", "tcp")

local function read_all(sock)
  local chunks = {}
  while true do
    local ok, data = sock:receive()
    if not ok then break end
    chunks[#chunks + 1] = data
    sock:set_timeout(500)
  end
  return table.concat(chunks)
end

local function modern_ping(host, port)
  local sock = nmap.new_socket()
  sock:set_timeout(3000)
  if not sock:connect(host, port) then return nil end

  -- Handshake (ID 0x00, proto 0, host, port, next state 1) + Status Request
  local hs = string.pack(">BBs1I2B", 0x00, 0x00, host.ip, port.number, 0x01)
  sock:send(string.pack("s1", hs) .. "\x01\x00")

  local data = read_all(sock)
  sock:close()
  return data:match("{.*}")
end

local function legacy_ping(host, port)
  local sock = nmap.new_socket()
  sock:set_timeout(3000)
  if not sock:connect(host, port) then return nil end

  -- 1.6 MC|PingHost (also works on Beta 1.8 through 1.5.2)
  local host_u16 = host.ip:gsub(".", "\0%1")
  local payload = string.pack(">BI2", 74, #host.ip) .. host_u16 .. string.pack(">I4", port.number)
  local pkt = "\xFE\x01\xFA"
    .. string.pack(">I2", 11) .. ("MC|PingHost"):gsub(".", "\0%1")
    .. string.pack(">I2", #payload) .. payload
  sock:send(pkt)

  local data = read_all(sock)
  sock:close()
  if data:byte(1) ~= 0xFF or #data < 4 then return nil end

  return (data:sub(4):gsub("..", function(c)
    local cp = string.unpack(">I2", c)
    if cp == 0 then return "\t" end
    if cp >= 0xD800 and cp <= 0xDFFF then return "?" end
    return utf8.char(cp)
  end))
end

action = function(host, port)
  return modern_ping(host, port) or legacy_ping(host, port)
end
```

## 3. Ping the hits with `nmap`

```bash
awk '/^open/ {print $4}' open.txt > ips.txt
nmap -Pn -n -p 25565 -iL ips.txt --script ./mc-ping.nse -oX servers.xml
```

For small ranges, skip `masscan` and run `nmap` directly:

```bash
nmap -Pn -n -p 25565 --open --script ./mc-ping.nse -oX servers.xml <target-range>
```
