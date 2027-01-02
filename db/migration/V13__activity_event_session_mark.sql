-- The browser-session mark is now kept on every step, signed in or not, so the steps a visitor took before
-- signing in can be told to be the same browser's. It is still a one-way hash and says nothing about the device.

COMMENT ON COLUMN udaped.activity_event.visitor IS
    'One-way mark of the browser session the step came from. Kept for visitors and for signed-in people.';

CREATE INDEX activity_event_visitor ON udaped.activity_event (visitor, occurred_at) WHERE visitor IS NOT NULL;
