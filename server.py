from flask import Flask, request, jsonify
import hmac
import hashlib
import json
import os
import time

app = Flask(__name__)

SLACK_SIGNING_SECRET = os.environ.get('SLACK_SIGNING_SECRET')
SLACK_WEBHOOK_URL = os.environ.get('SLACK_WEBHOOK_URL')

def verify_slack_request(request):
    """Verify that the request came from Slack"""
    slack_signature = request.headers.get('X-Slack-Signature', '')
    slack_request_timestamp = request.headers.get('X-Slack-Request-Timestamp', '')

    # Prevent replay attacks
    if abs(time.time() - int(slack_request_timestamp)) > 60 * 5:
        return False

    # Create the signature
    sig_basestring = f"v0:{slack_request_timestamp}:{request.get_data().decode('utf-8')}"
    my_signature = 'v0=' + hmac.new(
        SLACK_SIGNING_SECRET.encode(),
        sig_basestring.encode(),
        hashlib.sha256
    ).hexdigest()

    return hmac.compare_digest(my_signature, slack_signature)

@app.route('/health', methods=['GET'])
def health():
    """Health check endpoint"""
    return jsonify({"status": "ok"}), 200

@app.route('/slack/interactions', methods=['POST'])
def slack_interactions():
    """Handle Slack interactive component requests"""

    # Verify the request is from Slack
    if not verify_slack_request(request):
        return jsonify({"error": "Invalid request"}), 403

    # Parse the payload
    payload = json.loads(request.form.get('payload'))

    # Extract action information
    action = payload['actions'][0]
    action_id = action['action_id']
    user = payload['user']['name']

    # Handle the action
    if action_id == 'approve_post':
        # TODO: Post to Instagram here
        response_text = f"✅ Post approved by @{user}! Ready to post to Instagram."

        # Update the message to show it's been approved
        return jsonify({
            "replace_original": True,
            "blocks": [
                {
                    "type": "section",
                    "text": {
                        "type": "mrkdwn",
                        "text": payload['message']['blocks'][0]['text']['text']
                    }
                },
                {
                    "type": "section",
                    "text": {
                        "type": "mrkdwn",
                        "text": f"✅ *Approved by @{user}*\n_Ready to post to Instagram_"
                    }
                }
            ]
        })

    elif action_id == 'reject_post':
        # Handle rejection
        return jsonify({
            "replace_original": True,
            "blocks": [
                {
                    "type": "section",
                    "text": {
                        "type": "mrkdwn",
                        "text": payload['message']['blocks'][0]['text']['text']
                    }
                },
                {
                    "type": "section",
                    "text": {
                        "type": "mrkdwn",
                        "text": f"❌ *Rejected by @{user}*"
                    }
                }
            ]
        })

    return jsonify({"status": "ok"}), 200

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 10000))
    app.run(host='0.0.0.0', port=port)
