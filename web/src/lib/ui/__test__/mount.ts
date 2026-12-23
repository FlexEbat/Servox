import { mount } from "svelte";
import Suite from "./Suite.test.svelte";
import "../../../style.css";
mount(Suite, { target: document.getElementById("app")! });
