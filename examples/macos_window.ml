// Native AppKit window. Optional first argument: local video/audio file.
// Build with --target macos-arm64; --subsystem gui may package a .app.
import std.macos.application as app
import std.video as video

function main(args)
  application = app.initialize("MiniLang")
  window = app.createWindow("MiniLang — native macOS", 960, 540)
  player = void
  if len(args) > 0 then
    player = try(video.Player.open(args[0]))
    if typeof(player) == "error" then
      app.shutdown()
      return player
    end if
    attached = try(player.attach(window.contentView()))
    if typeof(attached) == "error" then
      player.close(); app.shutdown()
      return attached
    end if
    playing = try(player.play())
    if typeof(playing) == "error" then
      player.close(); app.shutdown()
      return playing
    end if
  end if
  // Closing the window or choosing Quit returns to MiniLang for cleanup.
  if player is video.Player then
    while window.isOpen()
      app.pumpEvents(16)
      // Refresh status and resize the video layer with its content view.
      player.pollEvent()
    end while
  else
    app.run()
  end if
  if player is video.Player then player.close() end if
  app.shutdown()
  return 0
end function
