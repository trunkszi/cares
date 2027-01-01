/**
 * @file resolver.hpp
 * @brief Proactor DNS resolver. `ResolveEndpoints` returns `Result<EndpointList>` by value.
 */
#pragma once

#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wmaybe-uninitialized"
#endif
#include <cares/channel/channel_core.hpp>
#include <cares/channel/library_guard.hpp>
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic pop
#endif
#include <ares.h>

#include <array>
#include <cares/channel/options.hpp>
#include <cares/resolver/resolver_detail.hpp>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <memory>
#include <optional>
#include <span>
#include <string_view>
#include <uring/uring.hpp>
#include <utility>

namespace cares {

template <std::size_t MaxInflight = 64, std::size_t MaxSockets = 16, std::size_t MaxCacheEntries = 256,
          std::size_t MaxStaticHosts = 64>
class Resolver {
  static_assert(MaxInflight > 0 && MaxInflight <= 64);
  static_assert(MaxSockets > 0 && MaxSockets <= 64);

 public:
  static constexpr std::uint8_t kSubsystemId = kPollSubsystemId;

  [[nodiscard]] static consteval uring::caps::RequiredCaps RequiredCaps() noexcept {
    return uring::caps::RequiredCaps::For<uring::abi::kOpPollAdd, uring::abi::kOpPollRemove, uring::abi::kOpTimeout,
                                          uring::abi::kOpTimeoutRemove>();
  }

#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wmaybe-uninitialized"
#endif
  [[nodiscard, gnu::noinline]] static Result<Resolver> FromSystem(uring::Proactor& proactor, ResolverConfig cfg = {}) noexcept {
    return FromSystem(proactor, cfg, {});
  }

  /** @brief Preserve system nameservers and search configuration while binding DNS sockets. */
  [[nodiscard, gnu::noinline]] static Result<Resolver> FromSystem(uring::Proactor& proactor, ResolverConfig cfg,
                                                                  SocketBinding binding) noexcept {
    auto resolver = InitBase(proactor, cfg);
    if (!resolver) return std::unexpected(resolver.error());
    auto core = ChannelCore<MaxInflight>::FromSystem(uarch::bind<&Resolver::OnSocketState>(*resolver), binding);
    if (!core) return std::unexpected(core.error());
    return FinalizeInit(std::move(*resolver), std::move(*core), {});
  }

  [[nodiscard, gnu::noinline]] static Result<Resolver> Create(uring::Proactor& proactor, const ChannelOptions& options,
                                                              ResolverConfig cfg = {}) noexcept {
    auto resolver = InitBase(proactor, cfg);
    if (!resolver) return std::unexpected(resolver.error());
    auto core = ChannelCore<MaxInflight>::Create(options, uarch::bind<&Resolver::OnSocketState>(*resolver));
    if (!core) return std::unexpected(core.error());
    return FinalizeInit(std::move(*resolver), std::move(*core), options.hosts_path.as_string_view());
  }

  Resolver(const Resolver&) = delete ("resolver owns one proactor claim");
  Resolver& operator=(const Resolver&) = delete ("resolver owns one proactor claim");
  Resolver(Resolver&& other) noexcept
      : polls_(other.config_.subsystem_id), cache_(other.config_.cache_config), config_(other.config_) {
    if (other.proactor_ != nullptr) {
      Steal(&other);
    } else if (other.phase_ == DriverPhase::Faulted) {
      phase_ = DriverPhase::Faulted;
      last_fault_ = other.last_fault_;
    }
  }
  Resolver& operator=(Resolver&& other) noexcept {
    if (this != &other) {
      detail::NoteResolverDestroyed(this);
      Quiesce();
      detail::ReleaseProactor(proactor_, config_.subsystem_id);
      proactor_ = nullptr;
      if (other.proactor_ != nullptr) {
        Steal(&other);
      } else {
        ResetInert(other.phase_ == DriverPhase::Faulted ? DriverPhase::Faulted : DriverPhase::Idle,
                   other.phase_ == DriverPhase::Faulted ? other.last_fault_ : Error{});
      }
    }
    return *this;
  }
  ~Resolver() noexcept {
    detail::NoteResolverDestroyed(this);
    Quiesce();
    core_.SetSocketObserver({});
    detail::ReleaseProactor(proactor_, config_.subsystem_id);
  }

#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic pop
#endif

  [[nodiscard]] Result<QueryHandle> SubmitEndpoints(std::string_view target, std::uint16_t default_port,
                                                    EndpointsCallback cb) noexcept {
    if (proactor_ == nullptr || pool_ == nullptr) return std::unexpected(Error::InvalidArgument());
    const auto parsed = ParseEndpoint(target, default_port);
    if (!parsed) return std::unexpected(parsed.error());
    if (auto fast = TryFast(*parsed); fast) {
      if (!*fast) return std::unexpected(fast->error());
      if (cb) {
        if (stepping_) {
          cb(std::move(*fast));
        } else {
          detail::StepGate gate{this, &stepping_};
          cb(std::move(*fast));
        }
      }
      return QueryHandle::Pack(0xffffu, 1, detail::kFastMark);
    }
    if (parsed->host.size() >= 256) return std::unexpected(Error::BadName());
    const auto bit = pool_->free_bits.lowest_one();
    if (!bit.has_value() || *bit >= pool_->nodes.size()) return std::unexpected(Error::CapacityExhausted());
    pool_->free_bits = pool_->free_bits.clear(*bit);
    const auto slot = static_cast<std::uint16_t>(*bit);
    auto& node = pool_->nodes[slot];
    const bool want_v4 = config_.family != IpFamily::Ipv6;
    const bool want_v6 = config_.family != IpFamily::Ipv4;
    const auto next_state = detail::InitNodeWord(node.state, slot, want_v4, want_v6);
    const auto gen = detail::NodeGeneration(next_state);
    node = EndpointNode{.owner = this, .state = next_state, .port = parsed->port, .callback = cb};
    node.host_len = static_cast<std::uint8_t>(parsed->host.size());
    for (std::uint8_t i = 0; i < node.host_len; ++i) node.host[i] = parsed->host[i];
    const auto name = std::string_view{node.host.data(), node.host_len};
    if (want_v4) {
      auto sub = core_.SubmitSearch(name, DnsClass::IN, DnsType::A, uarch::bind<&EndpointNode::OnV4>(node));
      if (!sub) {
        if (detail::NodeLive(node.state)) ReleaseNode(&node);
        return std::unexpected(sub.error());
      }
      if (detail::NodeLive(node.state)) node.v4 = *sub;
    }
    if (want_v6) {
      auto sub = core_.SubmitSearch(name, DnsClass::IN, DnsType::AAAA, uarch::bind<&EndpointNode::OnV6>(node));
      if (!sub) {
        if (detail::NodeLive(node.state)) {
          node.state = detail::MarkNodeSuppress(node.state);
          if (want_v4 && !detail::NodeV4Done(node.state)) static_cast<void>(core_.CancelQuery(node.v4));
          ReleaseNode(&node);
        }
        return std::unexpected(sub.error());
      }
      if (detail::NodeLive(node.state)) node.v6 = *sub;
    }
    return QueryHandle::Pack(slot, gen, detail::kJobMark);
  }

  [[nodiscard]] Result<EndpointList> ResolveEndpoints(std::string_view target, std::uint16_t default_port = 0,
                                                      std::uint32_t timeout_ms = 5000) noexcept {
    detail::EndpointWait wait;
    auto submitted = SubmitEndpoints(target, default_port, uarch::bind<&detail::EndpointWait::On>(wait));
    if (!submitted) return std::unexpected(submitted.error());
    if (!wait.done) {
      if (auto pumped = Pump(&wait.done, *submitted, timeout_ms); !pumped) return std::unexpected(pumped.error());
    }
    if (!wait.value) static_cast<void>(CancelQuery(*submitted));
    return std::move(wait.value);
  }

  [[nodiscard]] Result<QueryHandle> SubmitDnsRec(const DnsRecordRef& query_rec, DnsRecCallback cb) noexcept {
    return core_.SubmitDnsRec(query_rec, cb);
  }
  [[nodiscard]] Result<QueryHandle> SubmitQuery(std::string_view name, DnsClass qclass, DnsType qtype,
                                                DnsRecCallback cb) noexcept {
    return core_.SubmitQuery(name, qclass, qtype, cb);
  }
  [[nodiscard]] Result<QueryHandle> SubmitHostByName(std::string_view name, int family, HostCallback cb) noexcept {
    return core_.SubmitHostByName(name, family, cb);
  }
  [[nodiscard]] Result<QueryHandle> SubmitAddressInfo(std::string_view name, std::string_view service, IpFamily family,
                                                      AddrInfoCallback cb) noexcept {
    return core_.SubmitAddressInfo(name, service, family, cb);
  }
  template <typename RecordT>
  [[nodiscard]] Result<RecordT> Resolve(std::string_view qname, DnsType qtype, std::uint32_t timeout_ms = 5000) noexcept {
    auto wire = ResolveWire(qname, qtype, timeout_ms);
    if (!wire) return std::unexpected(wire.error());
    return detail::ExtractFromWire<RecordT>(wire->AsRef());
  }
  [[nodiscard]] Result<DnsRecord> ResolveWire(std::string_view qname, DnsType qtype, std::uint32_t timeout_ms = 5000) noexcept {
    detail::WireWait wait;
    auto submitted = core_.SubmitQuery(qname, DnsClass::IN, qtype, uarch::bind<&detail::WireWait::On>(wait));
    if (!submitted) return std::unexpected(submitted.error());
    if (!wait.done) {
      if (auto pumped = Pump(&wait.done, *submitted, timeout_ms); !pumped) return std::unexpected(pumped.error());
    }
    if (!wait.value) static_cast<void>(CancelQuery(*submitted));
    return std::move(wait.value);
  }
  [[nodiscard]] bool CancelQuery(QueryHandle handle) noexcept {
    if (handle.Qid() == detail::kFastMark) return false;
    if (handle.Qid() == detail::kJobMark) {
      auto* node = FindJob(handle);
      if (node == nullptr) return false;
      node->state = detail::MarkNodeSuppress(node->state);
      bool cancelled = false;
      if (detail::NodeWantV4(node->state) && !detail::NodeV4Done(node->state)) {
        cancelled = core_.CancelQuery(node->v4) || cancelled;
      }
      if (detail::NodeWantV6(node->state) && !detail::NodeV6Done(node->state)) {
        cancelled = core_.CancelQuery(node->v6) || cancelled;
      }
      if (detail::NodeLive(node->state)) ReleaseNode(node);
      return cancelled;
    }
    return core_.CancelQuery(handle);
  }
  void CancelAll() noexcept {
    if (pool_ != nullptr) {
      const bool in_cb = core_.InCallback();
      for (auto& node : pool_->nodes) {
        if (node.owner == this && detail::NodeLive(node.state)) {
          node.state = detail::MarkNodeSuppress(node.state);
          if (in_cb) {
            if (detail::NodeWantV4(node.state) && !detail::NodeV4Done(node.state)) {
              static_cast<void>(core_.CancelQuery(node.v4));
            }
            if (detail::NodeWantV6(node.state) && !detail::NodeV6Done(node.state)) {
              static_cast<void>(core_.CancelQuery(node.v6));
            }
          }
        }
      }
    }
    core_.CancelAll();
    if (pool_ != nullptr) {
      for (auto& node : pool_->nodes)
        if (node.owner == this && detail::NodeLive(node.state)) ReleaseNode(&node);
    }
  }
  void StepDriver() noexcept {
    if (proactor_ == nullptr || stepping_ || core_.InCallback()) return;
    detail::StepGate gate{this, &stepping_};
    if (phase_ == DriverPhase::Faulted) {
      PublishCallbacks();
      return;
    }
    phase_ = DriverPhase::HarvestReadySockets;
    Harvest();
    if (!gate.pin.alive) return;
    if (phase_ != DriverPhase::Faulted) {
      phase_ = DriverPhase::FlushSocketSubmissions;
      const auto flush_res = FlushSockets();
      const bool flush_backpressure = !flush_res && detail::IsTransientError(flush_res.error());
      if (!flush_res && !flush_backpressure) RecordFault(flush_res.error());
      if (phase_ != DriverPhase::Faulted) {
        if (!flush_backpressure) phase_ = DriverPhase::ReconcileTimer;
        const auto timer_res = ReconcileTimer();
        const bool timer_backpressure = !timer_res && detail::IsTransientError(timer_res.error());
        if (!timer_res && !timer_backpressure) RecordFault(timer_res.error());
        if (phase_ != DriverPhase::Faulted) {
          if (flush_backpressure)
            phase_ = DriverPhase::FlushSocketSubmissions;
          else if (timer_backpressure)
            phase_ = DriverPhase::ReconcileTimer;
          else
            phase_ = DriverPhase::Idle;
        }
      }
    }
    PublishCallbacks();
  }
  void InvalidateCache(std::string_view host) noexcept { cache_.Invalidate(host); }
  [[nodiscard]] Result<void> InsertStaticHost(std::string_view host, IpAddress ip) noexcept { return hosts_.Insert(host, ip); }
  [[nodiscard]] std::size_t ActiveQueryCount() const noexcept { return core_.ActiveQueryCount(); }
  [[nodiscard]] constexpr DriverPhase Phase() const noexcept { return phase_; }
  [[nodiscard]] constexpr std::uint8_t SubsystemId() const noexcept { return config_.subsystem_id; }
  [[nodiscard]] constexpr bool CanRoute(std::uint8_t id) const noexcept { return id == config_.subsystem_id; }
  /** @brief Replaces the observer for foreign-subsystem completion runs.
   *  Always overwrites the delegate so scoped unbind destructors never retain a dangling pointer.
   *  Clearing while sibling resolvers share this proactor faults this resolver.
   */
  void SetForeignBatchObserver(ForeignBatchObserver observer) noexcept {
    config_.foreign_observer = observer;
    if (proactor_ == nullptr) return;
    if (!detail::ForceUpdateProactorObserver(proactor_, config_.subsystem_id, static_cast<bool>(observer))) {
      RecordFault(Error::InvalidArgument());
    }
  }
  /** @brief Checked observer replacement: rejects clearing while siblings share this proactor without mutating. */
  [[nodiscard]] Result<void> TrySetForeignBatchObserver(ForeignBatchObserver observer) noexcept {
    if (proactor_ == nullptr) return std::unexpected(Error::InvalidArgument());
    if (!detail::UpdateProactorObserver(proactor_, config_.subsystem_id, static_cast<bool>(observer))) {
      return std::unexpected(Error::InvalidArgument());
    }
    config_.foreign_observer = observer;
    return {};
  }
  /** @brief Observer currently bound for foreign-subsystem completion runs. */
  [[nodiscard]] ForeignBatchObserver ForeignObserver() const noexcept { return config_.foreign_observer; }
  /** @brief Binds `Router::OnForeignDeliveries`, or clears the observer when `router` is null. */
  template <typename Router>
  void BindForeignRouter(Router* router) noexcept {
    SetForeignBatchObserver(router == nullptr ? ForeignBatchObserver{} : uarch::bind<&Router::OnForeignDeliveries>(*router));
  }
  /** @brief Checked router bind/unbind: rejects clearing while siblings share this proactor without mutating. */
  template <typename Router>
  [[nodiscard]] Result<void> TryBindForeignRouter(Router* router) noexcept {
    return TrySetForeignBatchObserver(router == nullptr ? ForeignBatchObserver{}
                                                        : uarch::bind<&Router::OnForeignDeliveries>(*router));
  }

  void OnCompletions(std::span<const uring::Delivery> deliveries) noexcept {
    detail::ResolverPin pin{this};
    auto flush_ready = [this, &pin](std::span<const ares_fd_events_t> batch) noexcept -> bool {
      ready_count_ = 0;
      std::array<ares_fd_events_t, MaxSockets> local{};
      for (std::size_t i = 0; i < batch.size(); ++i) local[i] = batch[i];
      if (auto res = core_.ProcessBatch(std::span<const ares_fd_events_t>{local.data(), batch.size()}); !res) {
        if (pin.alive) RecordFault(res.error());
      }
      return pin.alive && proactor_ != nullptr;
    };
    for (const auto& delivery : deliveries) {
      const auto token = delivery.completion.token;
      const auto result = delivery.completion.result;
      if (pool_ != nullptr) {
        const auto outcome = detail::MatchTimerCqe(pool_->timers, token, result);
        if (outcome.fired) timer_fired_ = true;
        if (outcome.matched) continue;
      }
      const auto next_ready =
          detail::HandlePollCqe(std::span{arms_}, &polls_, std::span{ready_}, ready_count_, token, result, flush_ready);
      if (!pin.alive || proactor_ == nullptr) return;
      ready_count_ = next_ready;
    }
  }

 private:
  struct EndpointNode {
    Resolver* owner{nullptr};
    DualStackWord state{};
    QueryHandle v4{};
    QueryHandle v6{};
    std::uint16_t port{0};
    std::uint32_t min_ttl{0xffffffffu};
    Error error{};
    EndpointList endpoints{};
    std::array<IpAddress, 16> addresses{};
    std::uint8_t address_count{0};
    std::array<char, 256> host{};
    std::uint8_t host_len{0};
    EndpointsCallback callback{};
    void OnV4(Result<DnsRecordRef> result) noexcept {
      if (owner != nullptr) owner->Finish(this, true, result);
    }
    void OnV6(Result<DnsRecordRef> result) noexcept {
      if (owner != nullptr) owner->Finish(this, false, result);
    }
  };

  struct EndpointPool {
    std::array<EndpointNode, MaxInflight> nodes{};
    uarch::Bitmap64 free_bits{detail::InitialFreeMask<MaxInflight>()};
    std::array<detail::TimerArm, 2> timers{};
    std::array<detail::PendingCallback, MaxInflight> pending{};
    [[nodiscard]] bool HasLiveKernelArms(std::span<const detail::PollArm> polls) const noexcept {
      return detail::AnyArmBusy(polls, timers);
    }
  };

  struct Dispatcher {
    Resolver* resolver{nullptr};
    [[nodiscard]] constexpr bool CanRoute(std::uint8_t id) const noexcept {
      return resolver != nullptr && resolver->CanRoute(id);
    }
    [[nodiscard]] uring::Result<void> DispatchBatch(std::span<const uring::Delivery> deliveries) noexcept {
      bool had_unrouted = false;
      while (!deliveries.empty()) {
        const auto id = uring::Subsystem(deliveries.front().completion.token);
        std::size_t count = 1;
        while (count < deliveries.size() && uring::Subsystem(deliveries[count].completion.token) == id) ++count;
        if (CanRoute(id))
          resolver->OnCompletions(deliveries.first(count));
        else if (resolver != nullptr && resolver->config_.foreign_observer) {
          // Drive already reaped this run; kNoEntry cannot put the CQEs back.
          resolver->config_.foreign_observer(deliveries.first(count));
        } else
          had_unrouted = true;
        deliveries = deliveries.subspan(count);
      }
      if (had_unrouted) return std::unexpected(uring::UringErrorCode::kInvalid);
      return {};
    }
  };

  explicit Resolver(LibraryGuard guard, uring::Proactor& proactor, ResolverConfig cfg,
                    std::unique_ptr<EndpointPool> pool) noexcept
      : guard_(std::move(guard)),
        proactor_(&proactor),
        polls_(cfg.subsystem_id),
        cache_(cfg.cache_config),
        config_(cfg),
        pool_(std::move(pool)) {}

  [[nodiscard]] static Result<Resolver> InitBase(uring::Proactor& proactor, ResolverConfig cfg) noexcept {
    if (!detail::SubsystemOk(cfg.subsystem_id)) return std::unexpected(Error::InvalidArgument());
    auto guard = LibraryGuard::Acquire();
    if (!guard) return std::unexpected(guard.error());
    if (auto gate = LibraryGuard::EnsureThreadingDisabled(); !gate) return std::unexpected(gate.error());
    Resolver resolver{std::move(*guard), proactor, cfg, std::make_unique<EndpointPool>()};
    resolver.polls_.SetSubsystemId(cfg.subsystem_id);
    if (!detail::ClaimProactor(resolver.proactor_, cfg.subsystem_id, static_cast<bool>(cfg.foreign_observer))) {
      resolver.proactor_ = nullptr;
      return std::unexpected(Error::InvalidArgument());
    }
    return resolver;
  }

  [[nodiscard]] static Result<Resolver> FinalizeInit(Resolver resolver, ChannelCore<MaxInflight> core,
                                                     std::string_view hosts_path) noexcept {
    resolver.core_ = std::move(core);
    resolver.Rebind();
    if (resolver.config_.enable_hosts) {
      const bool default_path = hosts_path.empty();
      const auto path = default_path ? std::string_view{"/etc/hosts"} : hosts_path;
      if (auto loaded = resolver.hosts_.LoadHostsFile(path);
          !loaded && !detail::HostsOverflowOptional(loaded.error(), default_path)) {
        return std::unexpected(loaded.error());
      }
    }
    return resolver;
  }

  void ResetInert(DriverPhase next_phase, Error fault) noexcept {
    guard_ = LibraryGuard{};
    proactor_ = nullptr;
    pool_.reset();
    core_.SetSocketObserver({});
    core_ = {};
    polls_.ClearAll();
    arms_.fill(detail::PollArm{});
    ready_count_ = pending_count_ = 0;
    timer_fired_ = false;
    stepping_ = false;
    phase_ = next_phase;
    last_fault_ = fault;
  }

  void Steal(Resolver* other) noexcept {
    if (other == nullptr || other->proactor_ == nullptr) return;
    detail::NoteResolverDestroyed(other);
    other->Quiesce();
    const bool other_faulted = other->phase_ == DriverPhase::Faulted || other->pool_ == nullptr;
    const auto other_fault = other->last_fault_;
    auto* proactor = std::exchange(other->proactor_, nullptr);
    const auto sub_id = other->config_.subsystem_id;
    if (other_faulted || !detail::TransferProactorClaim(proactor, sub_id)) {
      detail::ReleaseProactor(proactor, sub_id);
      other->ResetInert(DriverPhase::Idle, {});
      ResetInert(DriverPhase::Faulted, other_faulted ? other_fault : Error::InvalidArgument());
      return;
    }
    guard_ = std::move(other->guard_);
    proactor_ = proactor;
    core_.SetSocketObserver({});
    core_ = std::move(other->core_);
    polls_ = std::move(other->polls_);
    hosts_ = std::move(other->hosts_);
    cache_ = std::move(other->cache_);
    config_ = other->config_;
    pool_ = std::move(other->pool_);
    arms_ = other->arms_;
    other->arms_.fill(detail::PollArm{});
    other->ready_count_ = other->pending_count_ = 0;
    other->timer_fired_ = false;
    other->stepping_ = false;
    ready_count_ = pending_count_ = 0;
    timer_fired_ = false;
    stepping_ = false;
    phase_ = DriverPhase::Idle;
    last_fault_ = {};
    polls_.SetSubsystemId(config_.subsystem_id);
    Rebind();
  }

  void Rebind() noexcept {
    core_.SetSocketObserver(uarch::bind<&Resolver::OnSocketState>(*this));
    if (pool_ != nullptr) {
      for (auto& node : pool_->nodes)
        if (detail::NodeLive(node.state)) node.owner = this;
    }
  }

  void RecordFault(Error err) noexcept {
    if (last_fault_.IsOk()) last_fault_ = err;
    phase_ = DriverPhase::Faulted;
  }

  [[nodiscard]] Error FaultError() const noexcept {
    return last_fault_.IsOk() ? Error::FromUring(uring::UringErrorCode::kInvalid) : last_fault_;
  }

  void Quiesce() noexcept {
    if (proactor_ == nullptr || phase_ == DriverPhase::DrainingCancel) return;
    const bool was_faulted = phase_ == DriverPhase::Faulted;
    phase_ = DriverPhase::DrainingCancel;
    if (!detail::IsProactorOwnerThread(proactor_, config_.subsystem_id)) {
      // Detach socket observer before CancelAll so ares_cancel closing non-STAYOPEN sockets never touches the ring.
      core_.SetSocketObserver({});
      CancelAll();
      if (pool_ != nullptr && pool_->HasLiveKernelArms(arms_)) {
        RecordFault(Error::InvalidArgument());
        detail::LeakPinnedObject(pool_);
      } else {
        phase_ = was_faulted ? DriverPhase::Faulted : DriverPhase::Idle;
      }
      return;
    }
    CancelAll();
    for (auto& arm : arms_)
      if (arm.poll_live) RequestCancelArm(&arm);
    RemoveTimer();
    WaitOwnIdle();
    if (was_faulted) phase_ = DriverPhase::Faulted;
    if (phase_ == DriverPhase::Faulted && pool_ != nullptr && pool_->HasLiveKernelArms(arms_))
      detail::LeakPinnedObject(pool_);
    else if (phase_ != DriverPhase::Faulted)
      phase_ = DriverPhase::Idle;
  }
  void OnSocketState(int fd, SocketInterest interest) noexcept {
    if (interest == SocketInterest::None && phase_ != DriverPhase::DrainingCancel &&
        detail::IsProactorOwnerThread(proactor_, config_.subsystem_id)) {
      DisarmFd(fd);
    }
    auto slot = polls_.OnSocketState(fd, interest);
    if (!slot) {
      if (interest == SocketInterest::None && slot.error() == Error::NotFound()) return;
      if (phase_ != DriverPhase::DrainingCancel) RecordFault(slot.error());
    }
  }

  void FlushReadyBatch() noexcept {
    if (ready_count_ == 0) return;
    const auto count = std::exchange(ready_count_, 0);
    std::array<ares_fd_events_t, MaxSockets> local{};
    for (std::uint16_t i = 0; i < count; ++i) local[i] = ready_[i];
    if (auto res = core_.ProcessBatch(std::span<const ares_fd_events_t>{local.data(), count}); !res) {
      RecordFault(res.error());
    }
  }

  void Harvest() noexcept {
    detail::ResolverPin pin{this};
    if (std::exchange(timer_fired_, false)) core_.ProcessTimeouts();
    if (!pin.alive) return;
    FlushReadyBatch();
  }
  [[nodiscard]] Result<void> FlushSockets() noexcept {
    if (proactor_ == nullptr) return {};
    const auto retry = RetryPendingCancels();
    const auto flushed =
        detail::FlushPollSlots(proactor_, config_.subsystem_id, &polls_, std::span{arms_}, core_.ActiveQueryCount() != 0);
    if (!flushed) {
      if (!retry && !detail::IsTransientError(retry.error())) return retry;
      return flushed;
    }
    return retry;
  }
  [[nodiscard]] Result<void> ReconcileTimer() noexcept {
    if (proactor_ == nullptr || pool_ == nullptr) return {};
    const auto retry = RetryPendingCancels();
    const auto next = core_.NextTimeout(0);
    const auto now_ns = detail::NowNs();
    const auto reconciled =
        detail::ReconcileTimers(proactor_, config_.subsystem_id, pool_->timers, next, core_.ActiveQueryCount() != 0, now_ns);
    if (!reconciled) {
      if (!retry && !detail::IsTransientError(retry.error())) return retry;
      return reconciled;
    }
    return retry;
  }
  void RemoveTimer() noexcept {
    if (pool_ != nullptr)
      for (auto& timer : pool_->timers)
        if (timer.timeout_live) RequestCancelTimer(&timer);
  }
  void DisarmFd(int fd) noexcept {
    for (auto& arm : arms_) {
      if (arm.fd == fd && arm.poll_live && !arm.cancel_requested) {
        if (auto res = detail::RequestCancelPollArm(proactor_, config_.subsystem_id, &arm);
            !res && !detail::IsTransientError(res.error()) && phase_ != DriverPhase::DrainingCancel) {
          RecordFault(res.error());
        }
      }
    }
  }
  void RequestCancelArm(detail::PollArm* arm) noexcept {
    static_cast<void>(detail::RequestCancelPollArm(proactor_, config_.subsystem_id, arm));
  }
  void RequestCancelTimer(detail::TimerArm* timer) noexcept {
    static_cast<void>(detail::RequestCancelTimerArm(proactor_, config_.subsystem_id, timer));
  }
  [[nodiscard]] Result<void> RetryPendingCancels() noexcept {
    if (pool_ == nullptr) return {};
    return detail::RetryCancels(proactor_, config_.subsystem_id, arms_, pool_->timers);
  }
  [[nodiscard]] bool OwnBusy() const noexcept { return pool_ != nullptr && detail::AnyArmBusy(arms_, pool_->timers); }
  void WaitOwnIdle() noexcept {
    if (proactor_ != nullptr && pool_ != nullptr &&
        !detail::DrainOwnIdle(proactor_, config_.subsystem_id, arms_, pool_->timers, Dispatcher{this})) {
      RecordFault(Error::FromUring(uring::UringErrorCode::kDrainTimeout));
    }
  }
  void PublishCallbacks() noexcept {
    if (pending_count_ == 0 || pool_ == nullptr) return;
    if (stepping_) {
      detail::PublishPending<MaxInflight>(pool_->pending, std::exchange(pending_count_, 0));
      return;
    }
    detail::StepGate gate{this, &stepping_};
    detail::PublishPending<MaxInflight>(pool_->pending, std::exchange(pending_count_, 0));
  }
  void Finish(EndpointNode* node, bool v4, Result<DnsRecordRef> result) noexcept {
    if (node == nullptr || node->owner != this) return;
    node->state = detail::MarkNodeDone(node->state, v4);
    if (!detail::NodeSuppress(node->state)) {
      if (result)
        detail::RememberAnswers(node, *result, config_.family);
      else {
        node->state = detail::MarkNodeError(node->state);
        node->error = detail::PreferFamilyError(node->error, result.error());
      }
    }
    if (!detail::NodeAllDone(node->state)) return;
    if (!detail::NodeSuppress(node->state)) {
      StoreCache(*node);
      auto callback = node->callback;
      Result<EndpointList> out = node->endpoints.empty()
                                     ? std::unexpected(detail::NodeSawError(node->state) ? node->error : Error::NotFound())
                                     : Result<EndpointList>{node->endpoints};
      ReleaseNode(node);
      Enqueue(callback, std::move(out));
      return;
    }
    ReleaseNode(node);
  }
  void Enqueue(EndpointsCallback callback, Result<EndpointList> result) noexcept {
    if (!callback) return;
    if (pool_ == nullptr || pending_count_ >= pool_->pending.size())
      callback(std::move(result));
    else
      pool_->pending[pending_count_++] = detail::PendingCallback{callback, std::move(result)};
  }

  void ReleaseNode(EndpointNode* node) noexcept {
    if (node == nullptr || pool_ == nullptr) return;
    const auto slot = detail::NodeSlot(node->state);
    node->owner = nullptr;
    node->callback = {};
    node->state = detail::RetireNodeWord(node->state);
    if (slot < pool_->nodes.size()) pool_->free_bits = pool_->free_bits.set(slot);
  }

  [[nodiscard]] EndpointNode* FindJob(QueryHandle handle) noexcept {
    if (pool_ == nullptr || handle.Qid() != detail::kJobMark || handle.Slot() >= pool_->nodes.size()) return nullptr;
    auto& node = pool_->nodes[handle.Slot()];
    if (!detail::NodeLive(node.state) || node.owner != this || detail::NodeGeneration(node.state) != handle.Generation()) {
      return nullptr;
    }
    return &node;
  }
  [[nodiscard]] std::optional<Result<EndpointList>> TryFast(const ParsedEndpoint& parsed) noexcept {
    return detail::LookupFastPath(parsed, config_.family, config_.enable_cache, hosts_, &cache_);
  }
  void StoreCache(const EndpointNode& node) noexcept { detail::StoreNodeInCache(node, config_.enable_cache, &cache_); }

  void FailHandle(QueryHandle handle) noexcept {
    static_cast<void>(CancelQuery(handle));
    if (phase_ != DriverPhase::Faulted) StepDriver();
  }

  [[nodiscard]] Result<void> Pump(const bool* done, QueryHandle handle, std::uint32_t timeout_ms) noexcept {
    if (proactor_ == nullptr || pool_ == nullptr || done == nullptr) {
      static_cast<void>(CancelQuery(handle));
      return std::unexpected(Error::InvalidArgument());
    }
    if (stepping_ || core_.InCallback()) return detail::RejectReentrant(CancelQuery(handle));
    if (phase_ == DriverPhase::Faulted) {
      FailHandle(handle);
      return std::unexpected(FaultError());
    }
    // Drain synchronous completions already queued in `pool_->pending` before enforcing timeout_ms=0.
    PublishCallbacks();
    if (phase_ == DriverPhase::Faulted) {
      FailHandle(handle);
      return std::unexpected(FaultError());
    }
    Dispatcher dispatcher{this};
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds{timeout_ms};
    while (!*done) {
      if (phase_ == DriverPhase::Faulted) {
        FailHandle(handle);
        return std::unexpected(FaultError());
      }
      if (std::chrono::steady_clock::now() >= deadline) {
        FailHandle(handle);
        return std::unexpected(Error::Timeout());
      }
      StepDriver();
      if (phase_ == DriverPhase::Faulted) {
        FailHandle(handle);
        return std::unexpected(FaultError());
      }
      if (*done) break;
      auto remain = std::chrono::duration_cast<std::chrono::nanoseconds>(deadline - std::chrono::steady_clock::now());
      if (remain.count() < 0) remain = std::chrono::nanoseconds{0};
      auto waited = proactor_->WaitCompletions(1, remain, dispatcher);
      if (!waited && waited.error() == uring::UringErrorCode::kBusy) waited = proactor_->Tick(dispatcher);
      if (!waited && waited.error() != uring::UringErrorCode::kTimedOut && waited.error() != uring::UringErrorCode::kNoEntry) {
        FailHandle(handle);
        return std::unexpected(Error::FromUring(waited.error()));
      }
    }
    if (core_.ActiveQueryCount() == 0) WaitOwnIdle();
    if (phase_ == DriverPhase::Faulted) return std::unexpected(FaultError());
    return {};
  }

  LibraryGuard guard_;
  uring::Proactor* proactor_{nullptr};
  PollTable<MaxSockets> polls_{};
  ChannelCore<MaxInflight> core_{};
  StaticHostTable<MaxStaticHosts> hosts_{};
  DnsCache<MaxCacheEntries> cache_;
  ResolverConfig config_{};
  std::unique_ptr<EndpointPool> pool_{};
  DriverPhase phase_{DriverPhase::Idle};
  Error last_fault_{};
  bool timer_fired_{false};
  bool stepping_{false};
  std::array<detail::PollArm, MaxSockets> arms_{};
  std::array<ares_fd_events_t, MaxSockets> ready_{};
  std::uint16_t ready_count_{0};
  std::uint16_t pending_count_{0};
};

using DefaultResolver = Resolver<>;

}  // namespace cares
