// A small world map made of dots. Every row lists runs of land: start, length. One dot covers 2.5 degrees.
import { h, s, num, showTip } from "./ui.js";
const LAND = [[33,9,43,21],[24,17,48,16,110,6],[23,18,49,15,104,17],[8,5,25,7,34,3,40,4,50,13,81,2,100,35],[6,20,34,5,41,5,50,10,79,8,93,51],[5,34,42,5,51,6,63,3,77,10,88,56],[7,29,45,1,52,4,76,3,81,62],[7,6,14,20,41,2,54,1,74,5,82,52,136,2],[9,1,17,17,41,6,70,1,77,2,81,50,135,2],[7,1,19,19,41,7,70,1,75,1,77,1,80,48,134,3],[20,30,68,4,74,53,135,1],[21,27,70,1,73,55],[22,24,70,57],[22,25,72,12,91,1,93,34],[22,22,71,3,76,2,79,4,91,1,93,32,128,2],[22,21,68,5,77,2,80,2,83,7,91,1,94,29,128,1],[23,19,68,4,80,2,83,9,93,26,122,1,127,1],[23,18,69,7,86,34,122,1,126,2],[25,15,69,7,86,34,124,2],[27,13,68,17,86,35],[28,6,39,1,67,53],[29,4,67,19,87,5,93,2,97,23],[29,4,66,30,99,19,120,1],[30,3,36,1,41,1,65,22,88,7,100,7,109,6],[32,2,36,1,65,29,101,5,110,5],[34,4,65,23,89,4,102,3,111,4,120,1],[36,2,66,24,102,2,111,4,120,2],[38,1,42,4,66,26,102,2,111,1,113,2,121,1],[39,10,67,25,104,1,111,1,121,1],[41,10,68,4,74,17,112,1,118,1],[41,11,76,14,111,1,117,2],[40,12,76,13,111,2,116,3,120,1],[40,14,76,12,112,2,116,3,120,1,125,1],[40,17,76,12,113,1,120,1,125,5],[40,18,77,11,114,4,127,4],[40,17,77,11],[41,16,77,11,124,2],[42,14,77,11,91,1,124,2,128,1],[43,13,77,10,90,2,122,8],[44,12,77,9,90,2,120,11],[44,11,78,8,90,1,118,14],[44,10,78,8,90,1,118,15],[44,9,78,7,118,15],[44,8,79,6,118,15],[43,8,79,5,118,15],[43,7,80,1,127,5],[43,6,128,3,141,2],[43,4,142,1],[42,4,130,1,141,1],[42,4,139,2],[42,4],[42,3],[43,1],[44,1]];
// Where the bubble of a country goes: latitude and longitude of its middle.
const PLACE = { Argentina: [-35, -64], Australia: [-25, 134], Austria: [47, 14], Belgium: [50.5, 4.5], Brazil: [-10, -52], Canada: [56, -100], Chile: [-33, -71], China: [35, 104], Colombia: [4, -73], "Czech Republic": [49.8, 15.5], Czechia: [49.8, 15.5], Denmark: [56, 9.5], Egypt: [27, 30], Finland: [63, 26],
  France: [46.5, 2.5], Germany: [51, 10], Greece: [39, 22], Hungary: [47, 19], India: [21, 78], Indonesia: [-5, 113], Ireland: [53, -8], Israel: [31.5, 35], Italy: [42.8, 12.5], Japan: [36, 138], Kenya: [0, 38], Malaysia: [4, 102], Mexico: [23, -102], Morocco: [32, -6], Netherlands: [52.3, 5.5], "New Zealand": [-41, 174],
  Nigeria: [9, 8], Norway: [61, 9], Pakistan: [30, 70], Peru: [-10, -76], Philippines: [13, 122], Poland: [52, 19], Portugal: [39.5, -8], Romania: [46, 25], "Saudi Arabia": [24, 45], Singapore: [1.3, 103.8], "South Africa": [-30, 24], "South Korea": [36, 128], Spain: [40, -4], Sweden: [61, 15], Switzerland: [47, 8], Taiwan: [23.7, 121],
  Thailand: [15, 101], Turkey: [39, 35], Ukraine: [49, 32], "United Arab Emirates": [24, 54], "United Kingdom": [53, -1.5], "United States": [39, -98], Vietnam: [14, 108] };

export function world(counts, { chosen = [], onpick } = {}) {
  const svg = s("svg", { viewBox: "0 0 144 53", role: "group", "aria-label": "Servers by country" });
  let d = "";
  LAND.forEach((runs, y) => { for (let i = 0; i < runs.length; i += 2) for (let x = runs[i]; x < runs[i] + runs[i + 1]; x++) d += `M${x + 0.14} ${y + 0.5}a.36.36 0 1 0 .72 0a.36.36 0 1 0-.72 0`; });
  svg.append(s("path", { class: "land", d }));
  const list = Object.entries(counts).filter(([k]) => PLACE[k]).sort((a, b) => b[1] - a[1]), top = Math.max(1, ...list.map(([, n]) => n));
  for (const [name, n] of list) {
    const [lat, lon] = PLACE[name], x = (lon + 180) / 2.5, y = (78 - lat) / 2.5, r = 2.6 + 1.7 * Math.sqrt(n / top), text = `${name}\n${num(n)} ${n === 1 ? "server" : "servers"}`, pick = () => onpick?.(name);
    const spot = s("circle", { class: "spot" + (chosen.includes(name) ? " on" : ""), cx: x, cy: y, r, tabindex: 0, role: "button", "aria-label": text.replace("\n", ": "), onclick: pick, onkeydown: (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); pick(); } }, onmousemove: (e) => showTip(e, text), onmouseleave: () => showTip() });
    svg.append(spot, s("text", { x, y: y + 1 }, num(n)));
  }
  return h("div", { class: "world" }, svg);
}
export const onMap = (name) => !!PLACE[name];
