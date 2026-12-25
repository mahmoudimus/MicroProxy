# Masks card numbers in chat messages, both ways, also in pieces or compressed.
#
# Run: java LocalServer.java
# Run: java -jar microproxy.jar --reverse http://127.0.0.1:9000 \
#        --script on_websocket_message.star
# Try: echo 'my card is 4111111111111111' | websocat ws://127.0.0.1:8080/chat
# See: `my card is [card]`

def on_websocket_message(msg, ctx):
    if msg.type == "text":  # one that is not UTF-8 fails the hook, which closes the connection
        msg.text = re.sub(r"\b[0-9]{13,16}\b", "[card]", msg.text)
