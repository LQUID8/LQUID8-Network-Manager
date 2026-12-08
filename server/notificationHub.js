'use strict';

const EventEmitter = require('node:events');
const db = require('./db');

const notifEvents = new EventEmitter();
notifEvents.setMaxListeners(100);

function emitNotification({ event_type, severity = 'info', title, message, meta = {}, targetUserId = null }) {
  try {
    const saved = db.insertNotification({
      event_type,
      severity,
      title,
      message,
      meta: targetUserId ? { ...meta, targetUserId: String(targetUserId) } : meta
    });
    notifEvents.emit('notification', saved);
    return saved;
  } catch {
    return null;
  }
}

function isAllowedForUser(userId, notif, channel = 'web') {
  if (!notif) return false;
  if (notif.meta?.targetUserId && String(notif.meta.targetUserId) !== String(userId)) {
    return false;
  }
  const { prefs } = db.getUserNotificationPrefs(userId);
  if (channel === 'android' && prefs.push_enabled === false) {
    return false;
  }
  if (notif.event_type === 'test') return true;
  if (Object.prototype.hasOwnProperty.call(prefs, notif.event_type)) {
    return Boolean(prefs[notif.event_type]);
  }
  return true;
}

function getAllowedEventTypesForUser(userId) {
  const { prefs } = db.getUserNotificationPrefs(userId);
  return Object.entries(prefs)
    .filter(([k, v]) => v === true && k !== 'web_toast' && k !== 'push_enabled')
    .map(([k]) => k);
}

function emitFromDeviceChanges(changes) {
  if (!Array.isArray(changes) || changes.length === 0) return;
  for (const ch of changes) {
    const dev = ch.device || {};
    const name = dev.custom_hostname || dev.hostname || dev.vendor || dev.ip || 'Unknown Device';
    const ipStr = dev.ip ? ` (${dev.ip})` : '';
    const macStr = dev.mac ? ` [${dev.mac}]` : '';
    const vendorStr = dev.vendor && dev.vendor !== name ? ` • ${dev.vendor}` : '';

    if (ch.event === 'device.new') {
      emitNotification({
        event_type: 'device_new',
        severity: 'warning',
        title: `New Device Connected: ${name}`,
        message: `${name}${ipStr}${macStr}${vendorStr} joined your network for the first time.`,
        meta: { ip: dev.ip || '', mac: dev.mac || '', deviceId: dev.id || null }
      });
    } else if (ch.event === 'device.connected' || ch.event === 'device.unexpected') {
      emitNotification({
        event_type: 'device_connected',
        severity: ch.event === 'device.unexpected' ? 'warning' : 'info',
        title: `Device Connected: ${name}`,
        message: `${name}${ipStr}${vendorStr} connected to your network.`,
        meta: { ip: dev.ip || '', mac: dev.mac || '', deviceId: dev.id || null }
      });
    } else if (ch.event === 'device.missing') {
      emitNotification({
        event_type: 'device_offline',
        severity: 'warning',
        title: `Device Offline: ${name}`,
        message: `${name}${ipStr} is no longer reachable on the network.`,
        meta: { ip: dev.ip || '', mac: dev.mac || '', deviceId: dev.id || null }
      });
    } else if (ch.event === 'device.ip_changed') {
      emitNotification({
        event_type: 'device_ip_changed',
        severity: 'info',
        title: `IP Changed: ${name}`,
        message: `${name} changed IP from ${ch.previous_ip || '?'} to ${dev.ip || '?'}.`,
        meta: { ip: dev.ip || '', previousIp: ch.previous_ip || '', deviceId: dev.id || null }
      });
    }
  }
}

function onNotification(fn) {
  notifEvents.on('notification', fn);
}

function offNotification(fn) {
  notifEvents.off('notification', fn);
}

module.exports = {
  emitNotification,
  emitFromDeviceChanges,
  isAllowedForUser,
  getAllowedEventTypesForUser,
  onNotification,
  offNotification
};
