import os
import re
import json
import asyncio
import requests
from telethon import TelegramClient
from telethon.sessions import StringSession
from telethon.errors import FloodWaitError

import npvt_decode

# --- Secrets ---
API_ID = os.environ.get('TELEGRAM_API_ID')
API_HASH = os.environ.get('TELEGRAM_API_HASH')
SESSION_STRING = os.environ.get('TELEGRAM_SESSION_STRING')
GIST_ID = os.environ.get('GIST_ID')
GIST_TOKEN = os.environ.get('GIST_TOKEN')

# Channels harvested through the logged-in Telethon session. These
# are separate from channels.csv (scraped from public web previews
# by the Go collector): these channels are read with full message
# access so file attachments can be downloaded and mined.
CHANNELS = ['persianvpnhub', 'ShadowProxy66', 'beshkan']
# Fresh-start seed for a channel added long after it began posting:
# without it the first run would start at message 0 and spend weeks
# of 500-message windows replaying years of dead configs before
# reaching fresh posts. The seed applies only while the Gist holds
# no higher checkpoint for the channel, so it never moves a real
# checkpoint backwards. beshkan was at message 17440 on 2026-12-23;
# seeding just before that keeps the newest daily config posts.
SEED_CHECKPOINTS = {'beshkan': 17434}
OUTPUT_FILE = 'telegram_dump.txt'
CHECKPOINT_FILE = 'telegram_checkpoint.txt'
# Attachments larger than this are skipped: config files are small,
# and a huge document in a channel must not stall the run.
MAX_DOWNLOAD_BYTES = 5 * 1024 * 1024

# --- Gist Helper Functions ---
def get_checkpoints():
    if not GIST_ID or not GIST_TOKEN:
        print("⚠️ GIST_ID or GIST_TOKEN missing. Defaulting to fresh start.")
        return {}

    headers = {"Authorization": f"token {GIST_TOKEN}"}
    try:
        resp = requests.get(f"https://api.github.com/gists/{GIST_ID}", headers=headers)
        resp.raise_for_status()
        files = resp.json().get("files", {})
        if "checkpoints.json" in files:
            content = files["checkpoints.json"]["content"]
            return json.loads(content)
    except Exception as e:
        print(f"⚠️ Failed to load checkpoints: {e}")
    return {}

async def extract_attachment_text(message, channel):
    """Mine a message's document attachment for configs.

    Returns text to add to the dump, or None. Two file kinds are
    understood: .txt files, whose content is appended as-is (the Go
    extractor finds the config URIs in it), and .npvt files, which
    are decrypted and converted to share links by npvt_decode.
    Anything else, anything oversized, and anything that fails to
    decode is skipped with a printed reason: never silently.
    """
    fileinfo = message.file
    if fileinfo is None:
        return None
    name = (fileinfo.name or '').lower()
    is_txt = name.endswith('.txt')
    is_npvt = name.endswith('.npvt')
    if not (is_txt or is_npvt):
        return None
    if fileinfo.size and fileinfo.size > MAX_DOWNLOAD_BYTES:
        print(f"⚠️ {channel} msg {message.id}: attachment {name} is "
              f"{fileinfo.size} bytes, over the {MAX_DOWNLOAD_BYTES} cap. Skipped.")
        return None
    try:
        data = await message.download_media(file=bytes)
    except Exception as e:
        print(f"⚠️ {channel} msg {message.id}: attachment download failed: {e}")
        return None
    if not data:
        return None
    if is_txt:
        text = data.decode('utf-8', errors='replace')
        found = len(re.findall(
            r'(?:vless|vmess|trojan|ss|hysteria2|hy2)://', text))
        print(f"📎 {channel} msg {message.id}: {name} gave {found} configs.")
        return text
    try:
        links, skipped = npvt_decode.extract_links(data)
    except npvt_decode.PasswordProtected:
        print(f"⚠️ {channel} msg {message.id}: {name} is password-protected. Skipped.")
        return None
    except Exception as e:
        print(f"⚠️ {channel} msg {message.id}: {name} could not be decoded: {e}")
        return None
    print(f"🔓 {channel} msg {message.id}: {name} gave {len(links)} configs"
          + (f", {skipped} profiles skipped." if skipped else "."))
    return "\n".join(links)

async def collect_channel(client, channel, last_id):
    """Harvest one channel. Returns (texts, max_id).

    On a flood wait or an unexpected error the channel contributes
    nothing and its checkpoint does not move, so the next run retries
    the same window; other channels are unaffected.
    """
    print(f"--- Collecting {channel} (after message {last_id}) ---")
    texts = []
    max_id = last_id
    count = 0
    try:
        # Fetch messages NEWER than last_id, OLDEST first
        # (reverse=True). Order matters because of the limit: with
        # newest-first iteration, a backlog of more than 500 new
        # messages would return the newest 500 and the checkpoint
        # would jump past the older excess, skipping it forever.
        # Oldest-first returns the first 500 after last_id, so the
        # checkpoint handed to Go is the 500th message's ID and the
        # next run continues exactly where this one stopped.
        async for message in client.iter_messages(channel, min_id=last_id, limit=500, reverse=True):
            if message.id > max_id:
                max_id = message.id

            if message.text:
                texts.append(message.text)
                count += 1

            attachment_text = await extract_attachment_text(message, channel)
            if attachment_text:
                texts.append(attachment_text)
                count += 1
    except FloodWaitError as e:
        print(f"⚠️ Telegram Rate Limit on {channel}: Wait {e.seconds}s. Skipping channel...")
        return [], last_id
    except Exception as e:
        print(f"⚠️ Unexpected error on {channel}: {e}")
        return [], last_id

    print(f"✅ {channel}: extracted content from {count} messages.")
    return texts, max_id

async def main():
    print(f"--- Starting Stateful Python Collector for {CHANNELS} ---")

    if not API_ID or not API_HASH or not SESSION_STRING:
        print("❌ Error: Telegram Secrets not found.")
        return

    # 1. Load Checkpoints
    checkpoints = get_checkpoints()
    for channel, seed in SEED_CHECKPOINTS.items():
        if checkpoints.get(channel, 0) < seed:
            checkpoints[channel] = seed

    all_texts = []
    # Every channel's final checkpoint value for the sidecar file,
    # defaulting to its previous value so a failed channel never
    # advances.
    final_ids = {ch: checkpoints.get(ch, 0) for ch in CHANNELS}

    try:
        async with TelegramClient(StringSession(SESSION_STRING), int(API_ID), API_HASH) as client:
            for channel in CHANNELS:
                texts, max_id = await collect_channel(
                    client, channel, checkpoints.get(channel, 0))
                all_texts.extend(texts)
                final_ids[channel] = max_id
    except Exception as e:
        print(f"⚠️ Collector failed before finishing: {e}")
        all_texts = []

    # 2. Save Text Dump
    with open(OUTPUT_FILE, 'w', encoding='utf-8') as f:
        f.write("\n\n".join(all_texts))

    # 3. Do NOT advance the Gist checkpoints here. The checkpoints
    # used to be updated at this point — before the Go collector had
    # read, processed or published the dump — so a failed Go step or
    # git push lost those messages permanently. Instead, hand the
    # highest observed message ID per channel to the Go collector via
    # a sidecar file (one "channel=id" line each); it merges the
    # values into its checkpoint map and persists them to the Gist
    # only at the end of a successful run, after all outputs are
    # written.
    with open(CHECKPOINT_FILE, 'w', encoding='utf-8') as f:
        for channel in CHANNELS:
            f.write(f"{channel}={final_ids[channel]}\n")
    print(f"💾 Checkpoints handed to Go collector via {CHECKPOINT_FILE}: {final_ids}")

if __name__ == '__main__':
    asyncio.run(main())
