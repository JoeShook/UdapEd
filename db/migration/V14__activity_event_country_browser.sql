-- Where a step came from, coarsely: the country the load balancer places the request in, and the family of the
-- browser and operating system ("Chrome on Windows"). Not the address of the device.

ALTER TABLE udaped.activity_event
    ADD COLUMN country text,
    ADD COLUMN browser text;
