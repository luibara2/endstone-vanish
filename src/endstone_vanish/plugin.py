"""Endstone adapter for the protocol-pinned vanish firewall."""

from time import monotonic
from uuid import UUID

from endstone import Player
from endstone.command import Command, CommandSender
from endstone.event import (
    EventPriority,
    PacketReceiveEvent,
    PacketSendEvent,
    PlayerChatEvent,
    PlayerCommandEvent,
    PlayerDeathEvent,
    PlayerJoinEvent,
    PlayerQuitEvent,
    PlayerSkinChangeEvent,
    ServerListPingEvent,
    event_handler,
)
from endstone.plugin import Plugin

from .guard import GuardState, ProtocolGuard
from .protocol import (
    PLAYER_LIST,
    PacketCache,
    ProtocolError,
    ReplayProfile,
    TESTED_PROTOCOLS,
    LOCATOR_BAR,
    VERIFIED_PACKETS,
    filter_locator_bar,
    filter_player_list,
    packet_mentions_hidden,
    scrub_actor_references,
    world_effect_position,
)
from .settings import load_settings
from .state import PlayerIdentity, VanishRegistry

EFFECT_RADIUS = 8.0
OWN_EFFECT_SECONDS = 1.0
VIEWER_ACTION_PACKETS = frozenset({30, 36, 44})
DEPARTED_TICKS = 5
MESSAGE_COMMANDS = frozenset({"tell", "msg", "w"})


class VanishPlugin(Plugin):
    """Hide vanished players from unauthorized viewers at the packet boundary."""

    api_version = "0.11"

    commands = {
        "vanish": {
            "description": "Toggle your vanished state for this session.",
            "usages": ["/vanish"],
            "permissions": ["vanish.command"],
        }
    }

    permissions = {
        "vanish.command": {
            "description": "Allow a player to toggle vanish mode.",
            "default": "op",
        }
    }

    def on_enable(self) -> None:
        protocol = int(self.server.protocol_version)
        self._guard = ProtocolGuard(protocol, TESTED_PROTOCOLS)

        self.save_default_config()
        settings, warnings = load_settings(self.config)
        for warning in warnings:
            self.logger.warning(f"Vanish configuration: {warning}")

        self._registry = VanishRegistry(settings.admin_tag)
        self._cache = PacketCache(protocol)
        self._departed: dict[UUID, PlayerIdentity] = {}
        self._last_action: dict[UUID, float] = {}
        self._control_depth = 0
        self._viewer_access: dict[UUID, bool] = {}
        self._warned_packet_ids: set[int] = set()
        for player in self.server.online_players:
            self._viewer_access[self._uuid(player)] = self._is_privileged(player)

        self.register_events(self)
        self._sync_task = self.server.scheduler.run_task(
            self,
            self._sync_viewers,
            delay=settings.sync_period_ticks,
            period=settings.sync_period_ticks,
        )
        if self._guard.is_tested_protocol:
            self.logger.info(
                f"Vanish enabled for protocol {protocol} (admin tag: {settings.admin_tag})."
            )
        else:
            self.logger.warning(
                f"Vanish: protocol {protocol} is not one of the tested protocols "
                f"({self._guard.tested_list}). /vanish stays off until a live packet check "
                "passes (the next player join)."
            )

    def on_disable(self) -> None:
        registry = getattr(self, "_registry", None)
        cache = getattr(self, "_cache", None)
        if registry is None or cache is None:
            return

        self.server.scheduler.cancel_tasks(self)
        identities = registry.identities()
        for identity in identities:
            for viewer in list(self.server.online_players):
                if self._uuid(viewer) == identity.uuid:
                    continue
                if self._is_privileged(viewer):
                    continue
                try:
                    self._set_visible(viewer, identity, visible=True)
                except ProtocolError:
                    self.logger.error(
                        f"Could not restore {identity.name} while disabling: "
                        "replay cache is incomplete."
                    )
        registry.clear()
        cache.clear()
        self._viewer_access.clear()
        self.logger.info("Vanish disabled; session state cleared.")

    def on_command(
        self, sender: CommandSender, command: Command, args: list[str]
    ) -> bool:
        if command.name.lower() != "vanish":
            return False
        if args:
            sender.send_message("Usage: /vanish")
            return False
        if not isinstance(sender, Player):
            sender.send_message("Only an in-game player can use /vanish.")
            return True

        player_uuid = self._uuid(sender)
        if self._registry.is_vanished(player_uuid):
            return self._leave_vanish(sender)
        if not self._guard.usable:
            if self._guard.state is GuardState.FAILED:
                sender.send_message(f"§c{self._guard.admin_message()}")
            else:
                sender.send_message(f"§e{self._guard.pending_message()}")
            return True
        return self._enter_vanish(sender)

    def _enter_vanish(self, player: Player) -> bool:
        player_uuid = self._uuid(player)
        identity = self._identity(player)
        if self._cache.ensure_fallback(identity, self._replay_profile(player)):
            self.logger.warning(
                "Server-authored replay was unavailable; using a synthesized "
                "fallback until the server emits replacement packets."
            )
        regular_viewers = [
            viewer
            for viewer in self.server.online_players
            if self._uuid(viewer) != player_uuid and not self._is_privileged(viewer)
        ]
        if not self._registry.vanish(identity):
            player.send_message("You are already vanished.")
            return True

        for viewer in regular_viewers:
            self._set_visible(viewer, identity, visible=False)

        # A newly vanished player becomes an authorized viewer and must receive
        # any players that were already hidden from them.
        self._viewer_access[player_uuid] = True
        for other in self._registry.identities():
            if other.uuid != player_uuid:
                self._set_visible(player, other, visible=True)
        player.send_message("You are now vanished.")
        return True

    def _leave_vanish(self, player: Player) -> bool:
        player_uuid = self._uuid(player)
        current_identity = self._identity(player)
        self._cache.ensure_fallback(current_identity, self._replay_profile(player))

        # These viewers did not have the actor before the state transition.
        viewers_to_reveal = [
            viewer
            for viewer in self.server.online_players
            if self._uuid(viewer) != player_uuid and not self._is_privileged(viewer)
        ]
        identity = self._registry.unvanish(player_uuid)
        if identity is None:
            player.send_message("You are not vanished.")
            return True

        for viewer in viewers_to_reveal:
            self._set_visible(viewer, identity, visible=True)

        still_privileged = self._is_privileged(player)
        self._viewer_access[player_uuid] = still_privileged
        if not still_privileged:
            for other in self._registry.identities():
                self._set_visible(player, other, visible=False)
        player.send_message("You are visible again.")
        return True

    @event_handler(priority=EventPriority.HIGHEST, ignore_cancelled=True)
    def on_packet_send(self, event: PacketSendEvent) -> None:
        if self._control_depth:
            return

        try:
            added = self._cache.capture(event.packet_id, event.payload)
            if added and self._guard.record_success():
                self.logger.info(
                    f"Vanish: live packet check passed on protocol {self._guard.protocol}; "
                    "/vanish is enabled."
                )
        except ProtocolError as error:
            self._warn_packet_once(event.packet_id, "could not cache malformed payload")
            if event.packet_id in VERIFIED_PACKETS and self._guard.record_failure(
                f"packet {event.packet_id}: {error}"
            ):
                self.logger.error(self._guard.admin_message())
                self._notify_staff(self._guard.admin_message())

        hidden = (*self._registry.identities(), *self._departed.values())
        if not hidden:
            return

        viewer = event.player
        if viewer is not None:
            self._sync_viewer(viewer)
            if self._is_privileged(viewer):
                return

        try:
            if event.packet_id == PLAYER_LIST:
                filtered = filter_player_list(
                    event.payload,
                    frozenset(identity.uuid for identity in hidden),
                    self._guard.protocol,
                )
                if filtered is None:
                    event.cancel()
                elif filtered != event.payload:
                    event.payload = filtered
                return
            if event.packet_id == LOCATOR_BAR:
                # Filtered per waypoint rather than cancelled wholesale. One packet
                # carries waypoints for several players, so dropping all of it
                # freezes the locator bar for everyone on the server for as long as
                # anyone is vanished - and stops the vanished player's own marker
                # from ever being removed, because the removal is a 341 too.
                hidden_actor_ids = frozenset(identity.actor_id for identity in hidden)
                hidden_groups = frozenset(
                    group
                    for group in (
                        self._cache.locator_group_for(identity.actor_id)
                        for identity in hidden
                    )
                    if group is not None
                )
                filtered = filter_locator_bar(
                    event.payload, hidden_actor_ids, hidden_groups
                )
                if filtered is None:
                    event.cancel()
                elif filtered != event.payload:
                    event.payload = filtered
                return
            if packet_mentions_hidden(event.packet_id, event.payload, hidden):
                event.cancel()
                return
            position = world_effect_position(event.packet_id, event.payload)
            if position is not None and self._caused_by_hidden(position, viewer):
                event.cancel()
                return
            scrubbed = scrub_actor_references(event.packet_id, event.payload, hidden)
            if scrubbed != event.payload:
                event.payload = scrubbed
        except ProtocolError:
            # An identity-bearing packet that cannot be parsed must never be
            # allowed through to an unauthorized or not-yet-logged-in client.
            event.cancel()
            self._warn_packet_once(event.packet_id, "cancelled malformed identity payload")

    @event_handler(priority=EventPriority.MONITOR, ignore_cancelled=True)
    def on_packet_receive(self, event: PacketReceiveEvent) -> None:
        if event.packet_id in VIEWER_ACTION_PACKETS and event.player is not None:
            self._last_action[self._uuid(event.player)] = monotonic()

    @event_handler(priority=EventPriority.HIGHEST, ignore_cancelled=True)
    def on_player_chat(self, event: PlayerChatEvent) -> None:
        if not self._registry.is_vanished(self._uuid(event.player)):
            return
        # Endstone 0.11 exposes recipients through a read-only, by-value Python
        # list. Mutating that list does not change the native event, so cancel
        # the vanilla broadcast and deliver the formatted message explicitly.
        event.cancel()
        try:
            message = event.format.format(event.player.name, event.message)
        except (IndexError, KeyError, ValueError):
            message = f"<{event.player.name}> {event.message}"
        self._broadcast_privileged(message)

    @event_handler(priority=EventPriority.HIGHEST, ignore_cancelled=True)
    def on_player_command(self, event: PlayerCommandEvent) -> None:
        command_line = event.command.lstrip("/").strip()
        if not command_line:
            return
        command_name, _, arguments = command_line.partition(" ")
        command_name = command_name.lower().removeprefix("minecraft:")
        if command_name in MESSAGE_COMMANDS:
            self._refuse_message_to_hidden(event, arguments)
            return
        if command_name != "list":
            return
        if self._is_privileged(event.player):
            return

        visible = [
            player.name
            for player in self.server.online_players
            if not self._registry.is_vanished(self._uuid(player))
        ]
        event.cancel()
        event.player.send_message(
            f"There are {len(visible)}/{self.server.max_players} players online:"
        )
        event.player.send_message(", ".join(visible) if visible else "No visible players.")

    def _refuse_message_to_hidden(
        self, event: PlayerCommandEvent, arguments: str
    ) -> None:
        if self._is_privileged(event.player):
            return
        target = arguments.lstrip().casefold()
        for identity in self._registry.identities():
            name = identity.name.casefold()
            if target.startswith(f'"{name}"') or f"{target} ".startswith(f"{name} "):
                event.cancel()
                event.player.send_error_message("No targets matched selector")
                return

    @event_handler(priority=EventPriority.HIGHEST)
    def on_player_join(self, event: PlayerJoinEvent) -> None:
        player_uuid = self._uuid(event.player)
        self._viewer_access[player_uuid] = self._is_privileged(event.player)
        player = event.player
        self.server.scheduler.run_task(
            self, lambda: self._initialize_joined_viewer(player), delay=1
        )

    @event_handler(priority=EventPriority.HIGHEST)
    def on_player_quit(self, event: PlayerQuitEvent) -> None:
        player_uuid = self._uuid(event.player)
        was_vanished = self._registry.is_vanished(player_uuid)
        if was_vanished and event.quit_message is not None:
            message = event.quit_message
            event.quit_message = None
            self._broadcast_privileged(message, exclude=player_uuid)

        identity = self._registry.remove_session(player_uuid)
        if identity is not None:
            self._departed[player_uuid] = identity
            self.server.scheduler.run_task(
                self,
                lambda: self._departed.pop(player_uuid, None),
                delay=DEPARTED_TICKS,
            )
        self._cache.forget(player_uuid)
        self._viewer_access.pop(player_uuid, None)
        self._last_action.pop(player_uuid, None)

    @event_handler(priority=EventPriority.HIGHEST)
    def on_player_death(self, event: PlayerDeathEvent) -> None:
        if not self._registry.is_vanished(self._uuid(event.player)):
            return
        if event.death_message is not None:
            message = event.death_message
            event.death_message = None
            self._broadcast_privileged(message)

    @event_handler(priority=EventPriority.HIGHEST, ignore_cancelled=True)
    def on_player_skin_change(self, event: PlayerSkinChangeEvent) -> None:
        if not self._registry.is_vanished(self._uuid(event.player)):
            return
        if event.skin_change_message is not None:
            message = event.skin_change_message
            event.skin_change_message = None
            self._broadcast_privileged(message)

    @event_handler(priority=EventPriority.HIGHEST)
    def on_server_list_ping(self, event: ServerListPingEvent) -> None:
        # A server-list ping has no authenticated viewer, so its count must be
        # the public (ordinary-viewer) count.
        event.num_players = max(0, event.num_players - len(self._registry.identities()))

    def _caused_by_hidden(
        self, position: tuple[float, float, float], viewer: Player | None
    ) -> bool:
        """Attribute an effect to the nearest player and report if they are hidden.

        The viewer is a candidate only right after acting, so a hidden player
        standing next to them cannot be mistaken for the viewer.
        """

        nearest = EFFECT_RADIUS**2
        hidden = False
        dimension = self._dimension(viewer)
        viewer_uuid = None if viewer is None else self._uuid(viewer)
        if monotonic() - self._last_action.get(viewer_uuid, -OWN_EFFECT_SECONDS) < OWN_EFFECT_SECONDS:
            viewer_uuid = None
        for player in self.server.online_players:
            if viewer_uuid is not None and self._uuid(player) == viewer_uuid:
                continue
            location = getattr(player, "location", None)
            if location is None:
                continue
            if dimension is not None and self._dimension(player) != dimension:
                continue
            distance = sum(
                (self._number(location, axis) - value) ** 2
                for axis, value in zip("xyz", position)
            )
            if distance <= nearest:
                nearest = distance
                hidden = self._registry.is_vanished(self._uuid(player))
        return hidden

    @staticmethod
    def _dimension(player: Player | None) -> str | None:
        name = getattr(getattr(player, "dimension", None), "name", None)
        return None if name is None else str(name)

    def _is_staff(self, player: Player) -> bool:
        if bool(getattr(player, "is_op", False)):
            return True
        try:
            return self._registry.admin_tag in getattr(player, "scoreboard_tags", ())
        except TypeError:
            return False

    def _notify_staff(self, message: str) -> None:
        for player in list(self.server.online_players):
            if self._is_staff(player):
                player.send_message(message)

    def _warn_joined_staff(self, player: Player) -> None:
        if self._guard.state is not GuardState.FAILED:
            return
        try:
            if player in self.server.online_players and self._is_staff(player):
                player.send_message(f"§c{self._guard.admin_message()}")
        except (ReferenceError, RuntimeError):
            return

    def _initialize_joined_viewer(self, player: Player) -> None:
        try:
            # The player may have left during the one-tick initialization delay.
            if player not in self.server.online_players:
                return
            privileged = self._is_privileged(player)
            self._viewer_access[self._uuid(player)] = privileged
            self._warn_joined_staff(player)
            if not privileged:
                return
            for identity in self._registry.identities():
                if identity.uuid == self._uuid(player):
                    continue
                try:
                    self._set_visible(player, identity, visible=True)
                except ProtocolError:
                    self.logger.warning(
                        f"Could not initialize vanish visibility for {player.name}: "
                        "cache incomplete."
                    )
        except (ReferenceError, RuntimeError):
            # Endstone player wrappers can become invalid after a disconnect.
            return

    def _sync_viewers(self) -> None:
        online_ids: set[UUID] = set()
        for viewer in list(self.server.online_players):
            viewer_uuid = self._uuid(viewer)
            online_ids.add(viewer_uuid)
            self._sync_viewer(viewer)
        for stale in set(self._viewer_access) - online_ids:
            self._viewer_access.pop(stale, None)

    def _sync_viewer(self, viewer: Player) -> None:
        viewer_uuid = self._uuid(viewer)
        current = self._is_privileged(viewer)
        previous = self._viewer_access.get(viewer_uuid, current)
        self._viewer_access[viewer_uuid] = current
        if current == previous:
            return
        for identity in self._registry.identities():
            if identity.uuid == viewer_uuid:
                continue
            try:
                self._set_visible(viewer, identity, visible=current)
            except ProtocolError:
                self.logger.warning(
                    f"Could not update vanish visibility for {viewer.name}: "
                    "cache incomplete."
                )

    def _set_visible(
        self, viewer: Player, identity: PlayerIdentity, *, visible: bool
    ) -> None:
        if self._uuid(viewer) == identity.uuid:
            return
        packets = (
            self._cache.reveal_packets(identity.uuid)
            if visible
            else self._cache.hide_packets(identity)
        )
        self._control_depth += 1
        try:
            for packet_id, payload in packets:
                viewer.send_packet(packet_id, payload)
        finally:
            self._control_depth -= 1

    def _broadcast_privileged(self, message: object, exclude: UUID | None = None) -> None:
        for player in list(self.server.online_players):
            player_uuid = self._uuid(player)
            if player_uuid != exclude and self._is_privileged(player):
                player.send_message(message)

    def _is_privileged(self, player: Player) -> bool:
        return self._registry.can_see_vanished(
            self._uuid(player),
            getattr(player, "scoreboard_tags", ()),
            bool(getattr(player, "is_op", False)),
        )

    @staticmethod
    def _uuid(player: Player) -> UUID:
        value = player.unique_id
        return value if isinstance(value, UUID) else UUID(str(value))

    @classmethod
    def _identity(cls, player: Player) -> PlayerIdentity:
        return PlayerIdentity(
            uuid=cls._uuid(player),
            name=player.name,
            actor_id=int(player.id),
            runtime_id=int(player.runtime_id),
            xuid=str(getattr(player, "xuid", "") or ""),
        )

    @classmethod
    def _replay_profile(cls, player: Player) -> ReplayProfile:
        location = getattr(player, "location", None)
        velocity = getattr(player, "velocity", None)
        skin = getattr(player, "skin", None)
        skin_width, skin_height, skin_data = cls._rgba_snapshot(
            getattr(skin, "image", None)
        )
        cape_width, cape_height, cape_data = cls._rgba_snapshot(
            getattr(skin, "cape_image", None), default_size=0
        )

        game_mode = getattr(getattr(player, "game_mode", None), "name", "SURVIVAL")
        game_type = {
            "SURVIVAL": 0,
            "CREATIVE": 1,
            "ADVENTURE": 2,
            "SPECTATOR": 6,
        }.get(str(game_mode).upper(), 0)
        return ReplayProfile(
            x=cls._number(location, "x"),
            y=cls._number(location, "y"),
            z=cls._number(location, "z"),
            velocity_x=cls._number(velocity, "x"),
            velocity_y=cls._number(velocity, "y"),
            velocity_z=cls._number(velocity, "z"),
            pitch=cls._number(location, "pitch"),
            yaw=cls._number(location, "yaw"),
            game_type=game_type,
            is_operator=bool(getattr(player, "is_op", False)),
            fly_speed=cls._number(player, "fly_speed", 0.05),
            walk_speed=cls._number(player, "walk_speed", 0.1),
            xuid=str(getattr(player, "xuid", "") or ""),
            skin_id=str(getattr(skin, "id", "") or "Standard_Custom"),
            skin_width=skin_width,
            skin_height=skin_height,
            skin_data=skin_data,
            cape_id=str(getattr(skin, "cape_id", "") or ""),
            cape_width=cape_width,
            cape_height=cape_height,
            cape_data=cape_data,
        )

    @staticmethod
    def _number(source: object, attribute: str, default: float = 0.0) -> float:
        try:
            return float(getattr(source, attribute))
        except (AttributeError, TypeError, ValueError):
            return default

    @staticmethod
    def _rgba_snapshot(image: object, default_size: int = 64) -> tuple[int, int, bytes]:
        try:
            shape = tuple(int(value) for value in image.shape)  # type: ignore[attr-defined]
            raw = bytes(image.tobytes())  # type: ignore[attr-defined]
            if len(shape) == 3 and shape[2] == 4 and len(raw) == shape[0] * shape[1] * 4:
                return shape[1], shape[0], raw
            if len(shape) == 3 and shape[2] == 3 and len(raw) == shape[0] * shape[1] * 3:
                rgba = bytearray()
                for offset in range(0, len(raw), 3):
                    rgba.extend(raw[offset : offset + 3])
                    rgba.append(255)
                return shape[1], shape[0], bytes(rgba)
        except (AttributeError, TypeError, ValueError):
            pass
        if default_size <= 0:
            return 0, 0, b""
        return default_size, default_size, b"\xff\xff\xff\xff" * (default_size**2)

    def _warn_packet_once(self, packet_id: int, reason: str) -> None:
        if packet_id in self._warned_packet_ids:
            return
        self._warned_packet_ids.add(packet_id)
        self.logger.warning(
            f"Packet {packet_id}: {reason}; privacy policy failed closed."
        )
