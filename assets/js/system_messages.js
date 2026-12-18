// SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
//
// SPDX-License-Identifier: Apache-2.0

// System messages (`VarselWeb.Layouts.system_messages/1`). A message longer
// than one line gets its collapse button. A collapsed message stays collapsed
// across pages. Each message's key changes when the message does, so a
// changed message shows in full again. Controller pages run no hooks, so this
// is plain JS. LiveView patches reset the marks, so `keepState/2` carries them
// to the incoming element.

const STORAGE_KEY = "system-messages:collapsed"
const MESSAGE = "[data-system-message]"
const TOGGLE = "[data-system-message-toggle]"

function collapsedKeys() {
  try {
    return new Set(JSON.parse(localStorage.getItem(STORAGE_KEY)) || [])
  } catch (_error) {
    return new Set()
  }
}

function mark(el, collapsed) {
  el.toggleAttribute("data-collapsed", collapsed)
  el.querySelector(TOGGLE)?.setAttribute("aria-expanded", String(!collapsed))
}

// `scrollHeight` is the height of the whole body, also while it is clamped to
// its first line.
function fit(el) {
  const body = el.querySelector(".system-message-body")
  const toggle = el.querySelector(TOGGLE)
  if (!body || !toggle) return

  toggle.hidden = body.scrollHeight <= parseFloat(getComputedStyle(body).lineHeight) + 1
}

const resizes = new ResizeObserver((entries) => {
  entries.forEach((entry) => fit(entry.target.closest(MESSAGE)))
})

function apply() {
  const collapsed = collapsedKeys()

  document.querySelectorAll(MESSAGE).forEach((el) => {
    mark(el, collapsed.has(el.dataset.systemMessage))
    resizes.observe(el.querySelector(".system-message-body"))
    fit(el)
  })
}

function toggle(event) {
  const message = event.target.closest(TOGGLE)?.closest(MESSAGE)
  if (!message) return

  const collapse = !message.hasAttribute("data-collapsed")
  mark(message, collapse)

  // Keys of messages that no longer show are dropped, so the list stays as
  // long as the page's messages.
  const shown = new Set([...document.querySelectorAll(MESSAGE)].map((el) => el.dataset.systemMessage))
  const key = message.dataset.systemMessage
  const collapsed = [...collapsedKeys()].filter((kept) => shown.has(kept) && kept !== key)
  if (collapse) collapsed.push(key)

  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(collapsed))
  } catch (_error) {
    // Without storage the message stays collapsed on this page only.
  }
}

export function keepState(from, to) {
  if (to.dataset?.systemMessage) {
    mark(to, collapsedKeys().has(to.dataset.systemMessage))
  } else if (from.hasAttribute?.("data-system-message-toggle")) {
    to.hidden = from.hidden
  }
}

export function install() {
  document.addEventListener("click", toggle)
  window.addEventListener("phx:page-loading-stop", apply)

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", apply)
  } else {
    apply()
  }
}
