'use strict';
const $ = s => document.querySelector(s);
const csrf = $('meta[name=csrf-token]').content;
const expiry = $('#expiry');
if (expiry) expiry.addEventListener('change', () => { $('#custom-date').hidden = expiry.value !== 'custom'; });
document.querySelectorAll('[data-confirm]').forEach(form => form.addEventListener('submit', e => {
  if (!confirm(form.dataset.confirm)) e.preventDefault();
}));
document.querySelectorAll('[data-copy]').forEach(button => button.addEventListener('click', async () => {
  const input = document.getElementById(button.dataset.copy);
  try { await navigator.clipboard.writeText(input.value); button.textContent = 'Copied!'; }
  catch { input.focus(); input.select(); button.textContent = 'Select & copy'; }
}));
function countdown() {
  document.querySelectorAll('[data-expiry]').forEach(el => {
    const seconds = Math.ceil(Number(el.dataset.expiry) - Date.now() / 1000);
    if (seconds <= 0) { el.textContent = 'Link expired'; return; }
    const days = Math.floor(seconds / 86400), hours = Math.floor(seconds / 3600) % 24, mins = Math.floor(seconds / 60) % 60;
    el.textContent = days ? `Expires in ${days}d ${hours}h` : hours ? `Expires in ${hours}h ${mins}m` : `Expires in ${Math.max(1, mins)}m`;
  });
}
countdown(); setInterval(countdown, 30000);
function saved() { try { return JSON.parse(localStorage.getItem('parcel-recent') || '[]'); } catch { return []; } }
function remember(item) { try { localStorage.setItem('parcel-recent', JSON.stringify([item, ...saved()].slice(0, 15))); } catch {} }
function recent() {
  if (!$('#recent-list')) return;
  const items = saved(); $('#recent').hidden = !items.length; $('#recent-list').replaceChildren();
  items.forEach(item => {
    const li = document.createElement('li'), span = document.createElement('span'), a = document.createElement('a');
    span.textContent = item.title || 'Untitled transfer'; a.textContent = 'Manage ↗';
    // localStorage is untrusted input; only same-origin manage paths may become links.
    try { const u = new URL(item.manage_url, location.origin); if (u.origin !== location.origin || !u.pathname.startsWith('/m/')) return; a.href = u.href; } catch { return; }
    li.append(span, a); $('#recent-list').append(li);
  });
}
recent();
if ($('#clear-recent')) $('#clear-recent').onclick = () => { try { localStorage.removeItem('parcel-recent'); } catch {} recent(); };
if ($('#upload-form')) {
  let files = [], uploading = false;
  const picker = $('#file-picker'), queue = $('#file-queue'), drop = $('#dropzone');
  const human = size => size < 1024 ? `${size} B` : size < 1048576 ? `${(size/1024).toFixed(1)} KB` : `${(size/1048576).toFixed(1)} MB`;
  function draw() {
    queue.replaceChildren();
    files.forEach((file, index) => {
      const li = document.createElement('li'), content = document.createElement('div'), title = document.createElement('span'), detail = document.createElement('small'), remove = document.createElement('button'), progress = document.createElement('progress');
      content.className = 'queue-file'; title.textContent = file.name; detail.textContent = human(file.size); progress.max = 100; progress.value = 0; progress.hidden = true; progress.id = `progress-${index}`; progress.setAttribute('aria-label', `Upload progress for ${file.name}`);
      remove.className = 'remove-file'; remove.type = 'button'; remove.textContent = '×'; remove.setAttribute('aria-label', `Remove ${file.name}`);
      remove.onclick = () => { if (!uploading) { files.splice(index, 1); draw(); } };
      content.append(title, progress); li.append(content, detail, remove); queue.append(li);
    });
  }
  function add(incoming) { if (!uploading) { files.push(...incoming); draw(); $('#upload-error').textContent = ''; } }
  $('#browse').onclick = () => { if (!uploading) picker.click(); };
  picker.onchange = () => { add(picker.files); picker.value = ''; };
  ['dragenter','dragover'].forEach(type => drop.addEventListener(type, e => { e.preventDefault(); drop.classList.add('dragging'); }));
  ['dragleave','drop'].forEach(type => drop.addEventListener(type, e => { e.preventDefault(); drop.classList.remove('dragging'); }));
  drop.addEventListener('drop', e => add(e.dataTransfer.files));
  async function post(url, data) {
    const response = await fetch(url, { method:'POST', headers:{ 'X-CSRF-Token':csrf }, body:data });
    const result = await response.json(); if (!response.ok) throw new Error(result.error || 'The transfer couldn’t be saved. Please try again.'); return result;
  }
  function uploadOne(url, file, index) {
    return new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest(), data = new FormData(); data.append('files', file);
      const progress = $(`#progress-${index}`); progress.hidden = false;
      xhr.upload.onprogress = e => { if(e.lengthComputable) { progress.value = e.loaded / e.total * 100; } };
      xhr.open('POST', url); xhr.setRequestHeader('X-CSRF-Token', csrf); xhr.timeout = 600000;
      xhr.onload = () => { let result; try { result = JSON.parse(xhr.responseText); } catch { result = {}; }
        if (xhr.status >= 200 && xhr.status < 300) { progress.value = 100; resolve(result); }
        else reject(new Error(result.error || 'Upload failed. Please try again.'));
      };
      xhr.onerror = () => reject(new Error('Connection lost. Check your connection and try again.'));
      xhr.ontimeout = () => reject(new Error('That upload took too long. Please try a smaller transfer.'));
      xhr.send(data);
    });
  }
  $('#upload-form').onsubmit = async e => {
    e.preventDefault(); if (uploading) return;
    if (!files.length) { $('#upload-error').textContent = 'Pick a file first — anything you’d like to share.'; $('#browse').focus(); return; }
    if (files.length > 100) { $('#upload-error').textContent = 'Keep each transfer to 100 files or fewer.'; return; }
    uploading = true; $('#send').disabled = true; $('#send').textContent = 'Packing your files…'; $('#upload-error').textContent = '';
    try {
      const result = await post('/api/upload', new FormData(e.target));
      const path = `/api/upload/${result.id}/${result.token}`;
      for (let i=0; i<files.length; i++) { $('#send').textContent = `Uploading ${i+1} of ${files.length}…`; await uploadOne(`${path}/files`, files[i], i); }
      await post(`${path}/finish`, new FormData());
      $('#share-link').value = result.share_url; $('#manage-link').href = result.manage_url; $('#qr').src = `${result.manage_url}/qr`;
      $('.intro').hidden = true; $('#upload-workspace').hidden = true; $('#success').hidden = false;
      remember({title:e.target.elements.title.value || files[0].name, manage_url:result.manage_url}); recent();
      $('#success').scrollIntoView({block:'start', behavior:'smooth'});
      $('#share-link').focus({preventScroll:true});
    } catch (err) { $('#upload-error').textContent = err.message; }
    finally { uploading = false; $('#send').disabled = false; $('#send').innerHTML = 'Create share link <span aria-hidden="true">↗</span>'; }
  };
}
