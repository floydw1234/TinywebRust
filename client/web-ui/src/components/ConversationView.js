import React, { useState, useEffect, useRef } from 'react';
import { useParams, Link } from 'react-router-dom';
import './ConversationView.css';
import { detectRunningNodes, getMessages, sendMessage, submitContentEnvelope, putBlob, getBlobBytes, getBlobAnnouncements, DEFAULT_NODE_URLS } from '../utils/api';
import { createDirectMessage, createDirectMessageWithPayload } from '../utils/message';
import { decryptPayload } from '../utils/encryption';
import { prepareChatMedia, encryptBlob, wrapBlobKey, unwrapBlobKey, decryptBlob, buildBlobAnnouncementEnvelope, encodeDirectMessagePayload, decodeChatPayload, resolveMediaState, MEDIA_STATE_LABEL } from '../utils/chatMedia';
import keyStore from '../utils/keystore';
import sodium from 'libsodium-wrappers';

function toHex(bytes) {
  return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
}

function ConversationView() {
  const { userId } = useParams();
  const [messages, setMessages] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [newMessage, setNewMessage] = useState('');
  const [sending, setSending] = useState(false);
  const [selectedNode, setSelectedNode] = useState('');
  const [attachedFile, setAttachedFile] = useState(null);
  const [mediaStates, setMediaStates] = useState({});
  const fileInputRef = useRef(null);
  const nodeRef = useRef('');
  const mediaRetryRef = useRef({});

  useEffect(() => {
    loadMessages();
  }, [userId]);

  const loadMessages = async () => {
    setLoading(true);
    setError(null);

    try {
      // Initialize keystore first
      await keyStore.init();
      
      // Check if keypair is loaded
      if (!keyStore.isKeypairLoaded()) {
        setError('No keypair loaded. Please load or generate keys first.');
        setLoading(false);
        return;
      }

      // Always use first detected node (or first default node)
      const nodes = await detectRunningNodes();
      let nodeUrl = nodes.length > 0 ? nodes[0].url : '';
      if (!nodeUrl) {
        const defaultNodes = Object.values(DEFAULT_NODE_URLS);
        nodeUrl = defaultNodes[0] || '';
      }
      
      if (!nodeUrl) {
        setError('No running nodes detected. Please start docker containers first.');
        setLoading(false);
        return;
      }
      
      setSelectedNode(nodeUrl);
      nodeRef.current = nodeUrl;

      // Ensure sodium is ready
      await sodium.ready;

      // Get user's public key
      const userPubkey = keyStore.getPublicKeyHex();
      const userPubkeyBytes = sodium.from_hex(userPubkey);

      // Fetch messages from API (now returns Message array directly)
      const messageList = await getMessages(nodeUrl, userPubkey, userId);

      // Decrypt and format messages
      const formatted = [];
      
      for (const message of messageList) {
        try {
          // Determine if message is outgoing
          const isOutgoing = sodium.memcmp(
            new Uint8Array(message.header.senderPubkey),
            userPubkeyBytes
          );
          
          // Convert recipient pubkeys to X25519 for decryption
          const encryptionPubkeys = message.header.recipientsPubkey.map(ed25519Pubkey => 
            sodium.crypto_sign_ed25519_pk_to_curve25519(ed25519Pubkey)
          );
          
          // Decrypt message; media payloads are DirectMessage
          // protobuf (caption + media_ref), legacy ones raw text.
          let messageText = '[Unable to decrypt]';
          let mediaRef = null;
          try {
            const plaintext = await decryptPayload(
              message.encryptedPayload,
              encryptionPubkeys
            );
            const decoded = decodeChatPayload(plaintext);
            messageText = decoded.text;
            mediaRef = decoded.mediaRef;
          } catch (decryptErr) {
            console.warn('Failed to decrypt message:', decryptErr);
          }
          
          // Convert sender pubkey to hex for display
          const senderHex = Array.from(message.header.senderPubkey)
            .map(b => b.toString(16).padStart(2, '0'))
            .join('');
          
          // Convert timestamp from seconds to milliseconds
          const timestamp = message.header.timestamp * 1000;
          
          formatted.push({
            id: senderHex + '_' + timestamp, // Generate ID from sender and timestamp
            timestamp: timestamp,
            sender: senderHex,
            isOutgoing,
            content: messageText,
            mediaRef: mediaRef ? toHex(mediaRef) : null,
          });
        } catch (err) {
          console.error('Error processing message:', err);
          // Add error message as fallback
          const senderHex = Array.from(message.header.senderPubkey)
            .map(b => b.toString(16).padStart(2, '0'))
            .join('');
          formatted.push({
            id: senderHex + '_' + (message.header.timestamp * 1000),
            timestamp: message.header.timestamp * 1000,
            sender: senderHex,
            isOutgoing: false,
            content: '[Error processing message]',
          });
        }
      }

      // Sort by timestamp (oldest first)
      formatted.sort((a, b) => a.timestamp - b.timestamp);

      setMessages(formatted);
      for (const m of formatted) {
        if (m.mediaRef) resolveMedia(m);
      }
    } catch (err) {
      console.error('Error loading messages:', err);
      setError(err.message || 'Failed to load messages');
      setMessages([]);
    } finally {
      setLoading(false);
    }
  };

  const formatTime = (timestamp) => {
    return new Date(timestamp).toLocaleTimeString([], {
      hour: '2-digit',
      minute: '2-digit'
    });
  };

  const hexToString = (hex) => {
    try {
      // Convert hex to string (simplified - in reality would need proper decryption)
      let str = '';
      for (let i = 0; i < hex.length; i += 2) {
        str += String.fromCharCode(parseInt(hex.substr(i, 2), 16));
      }
      return str;
    } catch (e) {
      return hex; // Fallback to showing hex if conversion fails
    }
  };

  // Fetch + decrypt one message's blob into one of the four states.
  const resolveMedia = async (message) => {
    const blobIdHex = message.mediaRef;
    mediaRetryRef.current[message.id] = message;
    setMediaStates(prev => ({ ...prev, [message.id]: { state: 'pending' } }));
    try {
      const announcements = await getBlobAnnouncements(nodeRef.current, keyStore.getPublicKeyHex());
      const announcement = announcements.find(a => toHex(a.blob_id) === blobIdHex) || null;
      if (announcement && announcement.deleted) {
        setMediaStates(prev => ({ ...prev, [message.id]: { state: 'removed', kind: announcement.kind } }));
        return;
      }
      const fetched = await getBlobBytes(nodeRef.current, blobIdHex);
      if (fetched.status === 404) {
        const state = resolveMediaState({ announcement, fetchStatus: 404, decryptFailed: false });
        setMediaStates(prev => ({ ...prev, [message.id]: { state, kind: announcement ? announcement.kind : null } }));
        return;
      }
      if (!announcement) throw new Error('No announcement found for this media.');
      const blobKey = await unwrapBlobKey(announcement.key_wraps, keyStore.getPublicKey(), keyStore._getPrivateKey());
      const plaintext = await decryptBlob(fetched.bytes, blobKey);
      const mime = announcement.kind === 'video'
        ? ((announcement.filename || '').toLowerCase().endsWith('.webm') ? 'video/webm' : 'video/mp4')
        : 'image/jpeg';
      const url = URL.createObjectURL(new Blob([plaintext], { type: mime }));
      setMediaStates(prev => ({ ...prev, [message.id]: { state: 'ready', kind: announcement.kind, url } }));
    } catch (err) {
      console.warn('Media resolve failed:', err);
      setMediaStates(prev => ({ ...prev, [message.id]: { state: 'decrypt-failed', error: err.message } }));
    }
  };

  const handleAttachClick = () => { if (fileInputRef.current) fileInputRef.current.click(); };

  const handleSendMessage = async (e) => {
    e.preventDefault();
    console.log('[handleSendMessage] Starting send, newMessage:', newMessage, 'sending:', sending, 'selectedNode:', selectedNode);
    
    if ((!newMessage.trim() && !attachedFile) || sending || !selectedNode) {
      console.log('[handleSendMessage] Early return - validation failed');
      return;
    }

    setSending(true);
    setError(null);

    try {
      await sodium.ready;
      await keyStore.init();

      if (!keyStore.isKeypairLoaded()) {
        setError('No keypair loaded. Please load or generate keys first.');
        setSending(false);
        return;
      }

      const recipientPubkeyBytes = sodium.from_hex(userId);
      let message;

      if (attachedFile) {
        // Media path, design order: prepare -> encrypt -> announce
        // -> PUT bytes -> chat message referencing the blob.
        const prepared = await prepareChatMedia(attachedFile);
        const { blobBytes, blobId, blobKey } = await encryptBlob(prepared.bytes);
        const ownPubkey = keyStore.getPublicKey();
        const wraps = await wrapBlobKey(blobKey, [recipientPubkeyBytes, ownPubkey]);
        sodium.memzero(blobKey);
        const now = Math.floor(Date.now() / 1000);
        const record = {
          blob_id: blobId, size: blobBytes.length, kind: prepared.kind,
          filename: prepared.filename, sender_member_pubkey: ownPubkey,
          sender_device_pubkey: ownPubkey, created_at: now, updated_at: now,
          deleted: false, group_id: new Uint8Array(0), session_id: new Uint8Array(0),
          key_wraps: wraps, library: false,
        };
        const envelopeBytes = await buildBlobAnnouncementEnvelope(record, ownPubkey, keyStore._getPrivateKey());
        await submitContentEnvelope(selectedNode, envelopeBytes);
        await putBlob(selectedNode, toHex(blobId), blobBytes);
        const payload = encodeDirectMessagePayload(newMessage.trim(), blobId);
        message = await createDirectMessageWithPayload(recipientPubkeyBytes, payload);
      } else {
        message = await createDirectMessage(recipientPubkeyBytes, newMessage);
      }

      const result = await sendMessage(selectedNode, message);
      console.log('[handleSendMessage] Send result:', result);

      setNewMessage('');
      setAttachedFile(null);
      if (fileInputRef.current) fileInputRef.current.value = '';

      await loadMessages();
    } catch (err) {
      console.error('[handleSendMessage] Error sending message:', err);
      setError(err.message || 'Failed to send message');
    } finally {
      setSending(false);
    }
  };

  const shortenPubkey = (pubkey) => {
    if (!pubkey) return 'Unknown';
    return `${pubkey.slice(0, 8)}...${pubkey.slice(-8)}`;
  };

  if (loading) {
    return (
      <div className="conversation-view">
        <div className="conversation-header">
          <Link to="/" className="back-button">← Back</Link>
          <h2>Loading conversation...</h2>
        </div>
        <div className="loading">Loading messages...</div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="conversation-view">
        <div className="conversation-header">
          <Link to="/" className="back-button">← Back</Link>
          <h2>Conversation with {shortenPubkey(userId)}</h2>
        </div>
        <div className="error">Error loading messages: {error}</div>
      </div>
    );
  }

  return (
    <div className="conversation-view">
      <div className="conversation-header">
        <Link to="/" className="back-button">← Back</Link>
        <h2>Conversation with {shortenPubkey(userId)}</h2>
        <div className="conversation-actions">
          <button onClick={loadMessages} className="refresh-button" disabled={loading}>
            {loading ? '⏳' : '🔄'}
          </button>
          <button className="action-button">⋮</button>
        </div>
      </div>
      {selectedNode && (
        <div className="node-info">
          Connected to: {selectedNode}
        </div>
      )}

      <div className="messages-container">
        {messages.length === 0 ? (
          <div className="empty-messages">
            <p>No messages yet.</p>
            <p>Send the first message!</p>
          </div>
        ) : (
          messages.map((message, index) => {
            // Group consecutive messages from same sender
            const prevMessage = index > 0 ? messages[index - 1] : null;
            const showAvatar = !prevMessage || 
              prevMessage.isOutgoing !== message.isOutgoing ||
              (message.timestamp - prevMessage.timestamp) > 300000; // 5 minutes
            
            return (
              <div
                key={message.id}
                className={`message-wrapper ${message.isOutgoing ? 'outgoing' : 'incoming'}`}
              >
                {!message.isOutgoing && showAvatar && (
                  <div className="message-avatar">
                    {shortenPubkey(message.sender).charAt(0).toUpperCase()}
                  </div>
                )}
                <div className={`message-bubble ${message.isOutgoing ? 'outgoing' : 'incoming'}`}>
                  {message.mediaRef && (() => {
                    const media = mediaStates[message.id] || { state: 'pending' };
                    if (media.state === 'ready' && media.kind === 'video') {
                      return <video className="message-media" src={media.url} controls preload="metadata" />;
                    }
                    if (media.state === 'ready') {
                      return <img className="message-media" src={media.url} alt={message.content || 'Photo'} />;
                    }
                    if (media.state === 'removed') {
                      return <div className="message-media-state">Media removed</div>;
                    }
                    if (media.state === 'decrypt-failed') {
                      return <div className="message-media-state error-state">{MEDIA_STATE_LABEL['decrypt-failed']}{media.error ? ` ${media.error}` : ''}</div>;
                    }
                    return (
                      <div className="message-media-state">
                        {MEDIA_STATE_LABEL.pending}
                        <button type="button" className="media-retry" onClick={() => resolveMedia(mediaRetryRef.current[message.id] || message)}>Retry</button>
                      </div>
                    );
                  })()}
                  <div className="message-content">
                    {message.content || (message.mediaRef ? '' : '[Message]')}
                  </div>
                  <div className="message-time">
                    {formatTime(message.timestamp)}
                  </div>
                </div>
                {message.isOutgoing && showAvatar && (
                  <div className="message-avatar outgoing-avatar">
                    You
                  </div>
                )}
              </div>
            );
          })
        )}
      </div>

      {attachedFile && (
        <div className="attachment-chip">
          <span>{attachedFile.name} ({attachedFile.type || 'file'})</span>
          <button type="button" onClick={() => { setAttachedFile(null); if (fileInputRef.current) fileInputRef.current.value = ''; }}>Remove</button>
        </div>
      )}
      <form className="message-input-form" onSubmit={handleSendMessage}>
        <input
          ref={fileInputRef}
          type="file"
          accept="image/jpeg,image/png,image/webp,video/mp4,video/webm"
          style={{ display: 'none' }}
          onChange={(e) => setAttachedFile(e.target.files && e.target.files[0] ? e.target.files[0] : null)}
        />
        <button type="button" className="attach-button" onClick={handleAttachClick} aria-label="Attach photo or video">
          Attach
        </button>
        <input
          type="text"
          value={newMessage}
          onChange={(e) => setNewMessage(e.target.value)}
          placeholder={attachedFile ? 'Add a caption...' : 'Type a message...'}
          className="message-input"
          maxLength={200}
        />
        <button
          type="submit"
          className="send-button"
          disabled={(!newMessage.trim() && !attachedFile) || sending || !selectedNode}
        >
          {sending ? 'Sending...' : 'Send'}
        </button>
      </form>
    </div>
  );
}

export default ConversationView;
