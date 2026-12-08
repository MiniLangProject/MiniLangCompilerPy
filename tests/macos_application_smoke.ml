// Native acceptance smoke: briefly displays a real window and closes it.
import std.macos.application as app

function main(args)
  application = app.initialize("MiniLang native acceptance")
  window = app.createWindow("MiniLang AppKit smoke", 480, 270)
  if not window.isOpen() or window.contentView() == 0 then return 1 end if
  for i = 0 to 4 app.pumpEvents(10) end for
  if not window.close() or window.isOpen() then return 2 end if
  if not window.close() then return 3 end if
  app.quit()
  if not app.run() then return 4 end if
  if not app.shutdown() or not app.shutdown() then return 5 end if
  print "MACOS APPKIT [OK]"
  return 0
end function
