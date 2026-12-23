import test from 'node:test';
import assert from 'node:assert/strict';
import { setupFilm } from '../src/film.js';

const target = props => Object.assign({ on: {}, addEventListener(name, fn) { this.on[name] = fn; }, setAttribute(name, value) { this[name] = value; } }, props);
function stage(reduced = false) {
  const video = target({ paused: true, ended: false, muted: true, currentTime: 0,
    play() { this.paused = false; this.on.play(); return Promise.resolve(); }, pause() { this.paused = true; this.on.pause(); } });
  const play = target({}), sound = target({});
  const host = { querySelector: s => s === 'video' ? video : s === '[data-film-play]' ? play : sound };
  let seen;
  setupFilm(host, { matchMedia: () => ({ matches: reduced }), IntersectionObserver: class { constructor(fn) { seen = fn; } observe() {} } });
  return { video, play, sound, scroll: visible => seen([{ isIntersecting: visible }]) };
}

test('the film plays muted in view and pauses out of view', () => {
  const s = stage();
  assert.equal(s.play.textContent, 'Play');
  s.scroll(true); assert.equal(s.video.paused, false); assert.equal(s.video.muted, true); assert.equal(s.play.textContent, 'Pause');
  s.scroll(false); assert.equal(s.video.paused, true);
});

test('the film stays still for visitors who prefer less motion, until they press play', () => {
  const s = stage(true);
  s.scroll(true); assert.equal(s.video.paused, true);
  s.play.on.click(); assert.equal(s.video.paused, false);
});

test('a visitor who paused is not overruled by scrolling', () => {
  const s = stage();
  s.scroll(true); s.play.on.click(); s.scroll(true);
  assert.equal(s.video.paused, true);
});

test('sound starts only on request and replays from the beginning', () => {
  const s = stage();
  s.scroll(true); s.video.currentTime = 12; s.sound.on.click();
  assert.equal(s.video.muted, false); assert.equal(s.video.currentTime, 0); assert.equal(s.sound.textContent, 'Sound off');
});

test('a page without the film is left alone', () => assert.doesNotThrow(() => setupFilm(null)));

test('when the browser rejects the served film, it is fetched once and played from memory', async () => {
  const s = stage();
  let fetches = 0;
  const env = { matchMedia: () => ({ matches: false }), URL: { createObjectURL: () => 'blob:film' },
    fetch: async () => { fetches++; return { ok: true, blob: async () => ({}) }; } };
  const play = s.video.play;
  Object.assign(s.video, { src: '/assets/film.mp4', error: { code: 4 }, play() { return this.src === 'blob:film' ? play.call(this) : Promise.reject(new Error('not supported')); } });
  setupFilm({ querySelector: q => q === 'video' ? s.video : q === '[data-film-play]' ? s.play : s.sound }, env);
  s.play.on.click();
  await new Promise(resolve => setTimeout(resolve, 5));
  assert.equal(fetches, 1); assert.equal(s.video.src, 'blob:film'); assert.equal(s.video.paused, false);
});
