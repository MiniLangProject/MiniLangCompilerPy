package cycle_a
import cycle_b
counter = initialize()
function initialize()
    print "init-once"
    return 40
end function
function value()
    return counter + cycle_b.bump()
end function
