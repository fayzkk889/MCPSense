// The mark: an M whose valley catches an order that did not come from you.
// The ball sits in the cup with the same gap all the way round.
export const body = 'M5 7H17V17.5A15 15 0 0 0 47 17.5V7H59V57H47V31A15 15 0 0 1 17 31V57H5Z';
export const ball = { x: 32, y: 17.5, r: 10.5 };
export const mark = (cls = 'mark') => `<svg class="${cls}" viewBox="5 7 54 50" aria-hidden="true"><path fill="currentColor" d="${body}"/><circle class="mark-ball" cx="${ball.x}" cy="${ball.y}" r="${ball.r}" fill="currentColor"/></svg>`;
export const icon = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><path fill="#FFC414" d="M0 0h64v64H0z"/><g transform="translate(32 32) scale(.74) translate(-32 -32)" fill="#14150F"><path d="${body}"/><circle cx="${ball.x}" cy="${ball.y}" r="${ball.r}"/></g></svg>\n`;
