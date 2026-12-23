import { mount } from "svelte";
import AppShell from "./Root.svelte";
import "./style.css";

const app = document.getElementById("app");
if (!app) throw new Error("Missing application mount point");
mount(AppShell, { target: app });
