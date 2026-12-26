import std.console as console
import std.crypto as crypto
import std.encoding.hex as hex
import std.encoding.utf8 as utf8
import std.fs as fs
import std.io.buffered as buffered
import std.io.file as file
import std.io.temp as temp
import std.net as net
import std.path as path
import std.platform as platform
import std.process as process
import std.tls as tls
import std.uuid as uuid

function fakeTlsOpenClient(socket, options) return [socket, options.serverName] end function
function fakeTlsOpenServer(socket, options) return [socket, options.certificateReference] end function
// Deliberately short-write to verify that the public transport completes sends.
function fakeTlsSend(state, data)
  if len(data) > 2 then return 2 end if
  return len(data)
end function
rangedOffsets = []
function fakeTlsSendRange(state, data, offset, count)
  global rangedOffsets
  rangedOffsets = rangedOffsets + [offset]
  if count > 2 then return 2 end if
  return count
end function
function fakeTlsReceive(state, maximumBytes) return bytes("tls") end function
function fakeTlsShutdown(state) return true end function
function fakeTlsClose(state) return true end function

function check(condition, label)
  if not condition then print "[FAIL] " + label; return false end if
  print "[OK] " + label
  return true
end function

function checkFilesystemHelpers(directory)
  first = path.join(directory, "ä")
  nested = path.join(first, "nested")
  if not check(file.createDirectories(nested + path.separator()) == true, "create directories with trailing separator") then return false end if
  if not check(file.createDirectories(nested) == true, "create directories is idempotent") then return false end if
  handle = temp.createFile(nested)
  sample = bytes("aä🌍\r\n\nxyz")
  if not check(handle.append(sample, 0, len(sample)) == 0 and handle.close(), "exclusive temporary file") then return false end if
  second = temp.createFile(nested)
  ok = check(handle.path != second.path, "temporary paths are unique")
  second.close()
  fs.delete(second.path)
#if TARGET_OS != "minux"
  defaultTemp = temp.createFile()
  ok = check(fs.isFile(defaultTemp.path), "default temporary directory") and ok
  defaultTemp.close()
  fs.delete(defaultTemp.path)
#endif
  info = fs.metadata(handle.path)
  ok = check(not info.isDirectory and info.size == len(sample) and fs.metadata(nested).isDirectory, "filesystem metadata") and ok
#if TARGET_OS != "minux"
  ok = check(typeof(info.modifiedUnixMillis) == "int" and info.modifiedUnixMillis > 0, "metadata modification time") and ok
#endif
  ok = check(typeof(try(file.createDirectories(path.join(handle.path, "bad")))) == "error", "create directories rejects a file component") and ok
  reader = buffered.openRead(handle.path, 2)
  ok = check(typeof(try(reader.readLine(2))) == "error", "line limit across buffers") and ok
  ok = check(reader.readLine(8) == "aä🌍", "retry line with CRLF and split UTF-8") and ok
  ok = check(reader.readLine(0) == "", "empty line") and ok
  output = bytes(4, 33)
  ok = check(reader.readInto(output, 1, 2) == 2 and output == bytes("!xy!"), "buffered read preserves surrounding bytes") and ok
  ok = check(reader.readLine(16) == "z" and typeof(reader.readLine(16)) == "void", "unterminated final line and EOF") and ok
  ok = check(reader.close() and reader.close() and typeof(try(reader.readLine(16))) == "error", "reader close") and ok
  fs.delete(handle.path)
  file.removeDirectory(nested)
  file.removeDirectory(first)
  return ok
end function

function checkUtf8()
  text = "aä🌍"
  cursor = utf8.cursor(text)
  ok = check(utf8.length(text) == 3 and utf8.sub(text, 1, 1) == "ä" and utf8.sub(text, 3, 10) == "", "Unicode scalar count and slice")
  ok = check(utf8.reverse(text) == "🌍äa" and utf8.encode(127757) == "🌍", "Unicode reverse and encode") and ok
  ok = check(cursor.next() == 97 and cursor.next() == 228 and cursor.next() == 127757 and typeof(cursor.next()) == "void", "Unicode cursor offsets") and ok
  ok = check(not utf8.isValid(bytes([0xC0, 0x80])) and not utf8.isValid(bytes([0xED, 0xA0, 0x80])) and not utf8.isValid(bytes([0xF4, 0x90, 0x80, 0x80])), "reject malformed Unicode scalars") and ok
  ok = check(len(utf8.decodeBytes(bytes([0, 65]))) == 2 and typeof(try(utf8.decodeBytes(bytes([0xC3])))) == "error", "UTF-8 decode preserves NUL and rejects truncation") and ok
  return ok
end function

function main(args)
  failed = false
  if not check(platform.architecture() == "x64", "platform architecture") then failed = true end if
  if not check(path.fileName(path.join("alpha", "beta.txt")) == "beta.txt", "path join/name") then failed = true end if
  if not check(path.extension("alpha.beta") == ".beta", "path extension") then failed = true end if
  unicodePath = path.join("über", "größe.txt")
  if not check(path.fileName(unicodePath) == "größe.txt" and path.directoryName(unicodePath) == "über", "path UTF-8 segments") then failed = true end if
  if not check(path.changeExtension(unicodePath, "bin") == path.join("über", "größe.bin"), "path UTF-8 extension") then failed = true end if
#if TARGET_OS == "windows"
  if not check(path.fileName("C:\\root\\file.txt") == "file.txt" and path.directoryName("C:\\root\\file.txt") == "C:\\root", "path Windows separators") then failed = true end if
  if not check(path.isAbsolute("C:\\root") and path.isAbsolute("\\\\server\\share") and not path.isAbsolute("C:relative"), "path Windows absolute forms") then failed = true end if
#else
  if not check(path.isAbsolute("/root") and not path.isAbsolute("relative"), "path Linux absolute forms") then failed = true end if
#endif
  if not check(process.id() > 0, "process id") then failed = true end if
  executablePath = process.executablePath()
  if not check(typeof(executablePath) == "string" and len(executablePath) > 0, "process executable path") then failed = true end if
  if not check(typeof(process.currentDirectory()) == "string", "process current directory") then failed = true end if
  if not check(typeof(process.environment("PATH")) == "string", "process environment") then failed = true end if
  if not check(typeof(console.disableQuickEdit()) != "error", "console platform setup") then failed = true end if
  derived = crypto.pbkdf2Sha256(bytes("password"), bytes("salt"), 1, 32)
  if not check(hex.encode(derived) == "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b", "PBKDF2-SHA-256 vector") then failed = true end if
  identifier = uuid.v4()
  if not check(typeof(identifier) == "string" and uuid.isValid(identifier), "UUID v4") then failed = true end if
  listener = net.tcpListenAddress("127.0.0.1", 0, 4)
  if typeof(listener) == "error" then print "[FAIL] network listener: " + listener.message; return 6 end if
  if not check(net.setReceiveTimeout(listener, 1000) == true, "network receive timeout") then failed = true end if
  if not check(net.setSendTimeout(listener, 1000) == true, "network send timeout") then failed = true end if
  if not check(typeof(try(net.setReceiveTimeout(listener, 2147483648))) == "error", "network oversized timeout rejection") then failed = true end if
  if not check(net.setKeepAlive(listener, true) == true, "network keepalive") then failed = true end if
  if not check(net.setNoDelay(listener, true) == true, "network no-delay") then failed = true end if
  if not check(net.close(listener), "network close") then failed = true end if
  provider = tls.provider("test", fakeTlsOpenClient, fakeTlsOpenServer, fakeTlsSend, fakeTlsReceive, fakeTlsShutdown, fakeTlsClose)
  stream = tls.connectClient(provider, 7, tls.clientOptions("localhost"))
  if not check(tls.isStream(stream), "TLS provider contract") then failed = true end if
  if not check(tls.sendAll(stream, bytes("abc")) == 3 and tls.receive(stream, 16) == bytes("tls"), "TLS stream contract") then failed = true end if
  if not check(tls.shutdown(stream) == true and tls.close(stream) == true, "TLS stream lifecycle") then failed = true end if
  rangeProvider = tls.providerWithRange("range-test", fakeTlsOpenClient, fakeTlsOpenServer, fakeTlsSend, fakeTlsReceive, fakeTlsShutdown, fakeTlsClose, fakeTlsSendRange)
  rangeStream = tls.connectClient(rangeProvider, 8, tls.clientOptions("localhost"))
  if not check(tls.sendAll(rangeStream, bytes("abcde")) == 5 and rangedOffsets == [0, 2, 4], "TLS ranged partial sends") then failed = true end if
  if not check(tls.close(rangeStream) == true, "TLS ranged stream lifecycle") then failed = true end if
  if not check(typeof(tls.nativeProviderName()) == "string" and len(tls.nativeProviderName()) > 0, "TLS native provider selection") then failed = true end if
  invalidPinned = tls.clientOptions("localhost")
  invalidPinned.verifyPeer = false
  invalidPinned.sha256Pin = bytes(32, 0)
  invalidPinnedResult = try(tls.validateClientOptions(invalidPinned))
  if not check(typeof(invalidPinnedResult) == "error", "TLS pin validation is fail-closed") then failed = true end if

  directory = "platform-services-" + process.id()
  sourcePath = path.join(directory, "source.bin")
  destinationPath = path.join(directory, "published.bin")
  createdDirectory = file.createDirectory(directory)
  if not check(createdDirectory == true, "file create directory") then return 2 end if
  if not checkFilesystemHelpers(directory) then failed = true end if
  if not checkUtf8() then failed = true end if
  handle = file.createDurable(sourcePath)
  if typeof(handle) == "error" then print "[FAIL] file create: " + handle.message; return 3 end if
  payload = bytes([1, 2, 3, 4, 5, 6])
  if not check(file.writeAt(handle, 0, payload, 0, len(payload)) == len(payload), "file positional write") then failed = true end if
  if not check(file.flush(handle) == true, "file flush") then failed = true end if
  if not check(file.size(handle) == len(payload), "file size") then failed = true end if
  output = bytes(len(payload), 0)
  if not check(file.readExactAt(handle, 0, output, 0, len(output)) == len(output), "file positional read") then failed = true end if
  if not check(output == payload, "file roundtrip") then failed = true end if
  prefixSource = bytes([9, 8, 7, 6, 5, 4])
  if not check(file.writeAt(handle, 0, prefixSource, 0, 3) == 3, "file prefix write count") then failed = true end if
  prefixRead = bytes(8, 0xAA)
  if not check(file.readAt(handle, 0, prefixRead, 0, 3) == 3 and prefixRead == bytes([9, 8, 7, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA]), "file prefix read preserves tail") then failed = true end if
  offsetSource = bytes([90, 91, 92, 93])
  if not check(file.writeAt(handle, 3, offsetSource, 1, 2) == 2, "file offset write") then failed = true end if
  offsetRead = bytes(8, 0xAA)
  if not check(file.readAt(handle, 0, offsetRead, 2, 6) == 6 and offsetRead == bytes([0xAA, 0xAA, 9, 8, 7, 91, 92, 6]), "file offset read preserves guards") then failed = true end if
  shortRead = bytes(5, 0xAA)
  if not check(file.readAt(handle, 4, shortRead, 2, 3) == 2 and shortRead == bytes([0xAA, 0xAA, 92, 6, 0xAA]), "file short read copies only available bytes") then failed = true end if
  if not check(file.readAt(handle, 6, shortRead, 0, 3) == 0 and shortRead == bytes([0xAA, 0xAA, 92, 6, 0xAA]), "file EOF preserves destination") then failed = true end if
  if not check(typeof(try(file.writeAt(handle, 0, offsetSource, 2, 3))) == "error", "file invalid write range") then failed = true end if
  if not check(file.lock(handle, "exclusive", false) == true, "file exclusive lock") then failed = true end if
  contender = file.openReadWrite(sourcePath, false)
  conflict = try(file.lock(contender, "exclusive", false))
  if not check(typeof(conflict) == "error" and conflict.code == file.LOCK_CONFLICT, "file lock conflict") then failed = true end if
  ignoredContenderClose = file.close(contender)
  if not check(file.unlock(handle) == true, "file unlock") then failed = true end if
  if not check(file.truncate(handle, 3) == true and file.size(handle) == 3, "file truncate") then failed = true end if
  if not check(file.close(handle) == true, "file close") then failed = true end if
  if not check(file.atomicMove(sourcePath, destinationPath, true) == true, "file atomic move") then failed = true end if
  published = file.readAllBytes(destinationPath, 1024)
  if not check(typeof(published) == "bytes" and len(published) == 3, "bounded file read") then failed = true end if
  if not check(file.syncDirectory(directory) == true, "directory sync") then failed = true end if
  if not check(fs.delete(destinationPath), "file cleanup") then failed = true end if
  if not check(file.removeDirectory(directory) == true, "directory cleanup") then failed = true end if
  if failed then return 1 end if
  print "=== PLATFORM SERVICES DONE ==="
  return 0
end function
