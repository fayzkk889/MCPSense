// The film plays muted when it comes into view, unless the visitor prefers less motion.
export function setupFilm(host, env = globalThis) {
  if (!host) return;
  const video = host.querySelector('video');
  const play = host.querySelector('[data-film-play]');
  const sound = host.querySelector('[data-film-sound]');
  const still = env.matchMedia('(prefers-reduced-motion: reduce)');
  let chosen = false; // once the visitor presses a button, scrolling no longer decides
  // Safari refuses a video from a server that cannot send parts of a file, and
  // the hosting cannot. Then fetch the whole film once and play it from memory.
  let whole;
  const start = () => Promise.resolve(video.play()).catch(async () => {
    if (!video.error || whole) return;
    whole = true;
    try {
      const response = await env.fetch(video.currentSrc || video.src);
      if (!response.ok) throw new Error('Film unavailable');
      video.src = env.URL.createObjectURL(await response.blob());
      await video.play();
    } catch { whole = false; }
  });
  const label = () => { play.textContent = video.ended ? 'Play again' : video.paused ? 'Play' : 'Pause'; };
  for (const event of ['play', 'pause', 'ended']) video.addEventListener(event, label);
  play.addEventListener('click', () => { chosen = true; if (video.paused) start(); else video.pause(); });
  sound.addEventListener('click', () => {
    chosen = true;
    video.muted = !video.muted;
    sound.textContent = video.muted ? 'Sound on' : 'Sound off';
    sound.setAttribute('aria-pressed', String(!video.muted));
    if (!video.muted) { video.currentTime = 0; start(); }
  });
  if (env.IntersectionObserver) new env.IntersectionObserver(entries => {
    if (chosen || still.matches) return;
    if (entries.at(-1).isIntersecting) { if (!video.ended) start(); } else video.pause();
  }, { threshold: .5 }).observe(video);
  label();
}
